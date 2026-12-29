// Mafiayab phone login server (Node.js, zero dependencies).
// Runs on Iranian Node hosting (cPanel Setup Node.js App / Passenger)
// and on Darkube/Liara-style PaaS: `npm start`, listens on process.env.PORT.
//
// Flow: app -> POST /send-code {phone} -> SMS.ir verify template SMS
//       app -> POST /verify-code {phone, code}
//              -> server exchanges the custom token with Identity
//                 Toolkit (www.googleapis.com is 403 from Iran, so the
//                 Android SDK signInWithCustomToken cannot do it there)
//              -> {uid, idToken, refreshToken, expiresIn}
//       app -> POST /refresh-token {refreshToken} -> fresh idToken
//
// Environment variables (set in the hosting panel, never in code/app):
//   SMSIR_API_KEY                 SMS.ir panel API key
//   SMSIR_TEMPLATE_ID             approved SMS.ir template id
//   SMSIR_CODE_PARAM              template parameter name (default CODE)
//   FIREBASE_SERVICE_ACCOUNT_JSON full service-account JSON (one line)
//   OTP_PEPPER                    random long string for code hashing
//   FIREBASE_API_KEY              optional; defaults to the public
//                                 client key already shipped in the APK
//
// OTPs and rate limits live in memory: one small instance is enough for
// this service, and a restart only invalidates codes younger than 5 min.

"use strict";
const http = require("http");
const crypto = require("crypto");

const CODE_TTL_MS = 5 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_SENDS_PER_PHONE_PER_HOUR = 5;
const MAX_SENDS_PER_IP_PER_HOUR = 20;
const MAX_VERIFY_ATTEMPTS = 5;
// Public Firebase client API key (same one inside google-services.json /
// the APK; not a secret). Env override wins.
const DEFAULT_FIREBASE_API_KEY = "AIzaSyCLUx6xKHhFCeS_YHEmeKOlChI8XdBGGsw";

const otps = new Map(); // phone -> {hash, attempts, expiresAt}
const cooldowns = new Map(); // phone -> expiresAt
const counters = new Map(); // key -> {count, expiresAt}

function normalizePhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  let national = null;
  if (digits.startsWith("98") && digits.length === 12) national = digits.slice(2);
  else if (digits.startsWith("0") && digits.length === 11) national = digits.slice(1);
  else if (digits.length === 10) national = digits;
  if (!national || !national.startsWith("9") || national.length !== 10) return null;
  return "0" + national;
}

function hmacHex(secret, text) {
  return crypto.createHmac("sha256", secret).update(text).digest("hex");
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function bumpCounter(key, limit) {
  const now = Date.now();
  let entry = counters.get(key);
  if (!entry || entry.expiresAt <= now) {
    entry = { count: 0, expiresAt: now + 3600 * 1000 };
    counters.set(key, entry);
  }
  if (entry.count >= limit) return false;
  entry.count += 1;
  return true;
}

function cleanup() {
  const now = Date.now();
  for (const [k, v] of otps) if (v.expiresAt <= now) otps.delete(k);
  for (const [k, v] of cooldowns) if (v <= now) cooldowns.delete(k);
  for (const [k, v] of counters) if (v.expiresAt <= now) counters.delete(k);
}
setInterval(cleanup, 60 * 1000).unref();

function base64Url(input) {
  return Buffer.from(input).toString("base64url");
}

function mintCustomToken(env, phone) {
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iss: sa.client_email,
    sub: sa.client_email,
    aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
    iat: now,
    exp: now + 3600,
    uid: `phone_98${phone.slice(1)}`,
    claims: { phone },
  };
  const signingInput = `${base64Url(JSON.stringify(header))}.${base64Url(JSON.stringify(payload))}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingInput);
  const signature = signer.sign(sa.private_key);
  return `${signingInput}.${base64Url(signature)}`;
}

async function exchangeCustomToken(env, customToken) {
  const key = env.FIREBASE_API_KEY || DEFAULT_FIREBASE_API_KEY;
  const res = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=${key}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: customToken, returnSecureToken: true }),
    }
  );
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.idToken || !data.refreshToken) {
    throw new Error(`identitytoolkit exchange failed: HTTP ${res.status}`);
  }
  return data; // {localId, idToken, refreshToken, expiresIn, isNewUser}
}

async function refreshIdToken(env, refreshToken) {
  const key = env.FIREBASE_API_KEY || DEFAULT_FIREBASE_API_KEY;
  const res = await fetch(`https://securetoken.googleapis.com/v1/token?key=${key}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }).toString(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.id_token) {
    throw new Error(`securetoken refresh failed: HTTP ${res.status}`);
  }
  return data; // {user_id, id_token, refresh_token, expires_in}
}

const CORS_ORIGINS = new Set(["https://mafiayab.onrender.com","http://localhost:3000","http://127.0.0.1:3000"]);
function corsHeaders(req){const o=req&&req.headers&&req.headers.origin;return o&&CORS_ORIGINS.has(o)?{"Access-Control-Allow-Origin":o,"Access-Control-Allow-Methods":"POST, GET, OPTIONS","Access-Control-Allow-Headers":"Content-Type","Vary":"Origin"}:{}}
function sendJson(res, status, body, req) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
    ...corsHeaders(res._req),
  });
  res.end(text);
}

function readBody(req) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > 10 * 1024) {
        resolve({});
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}

async function sendCode(req, res, env) {
  const body = await readBody(req);
  const phone = normalizePhone(body.phone);
  if (!phone) return sendJson(res, 400, { error: "شماره موبایل درست نیست" });
  if (!env.SMSIR_API_KEY || !env.SMSIR_TEMPLATE_ID || !env.OTP_PEPPER) {
    return sendJson(res, 503, { error: "سرور پیامک هنوز تنظیم نشده است" });
  }
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown")
    .split(",")[0].trim();
  if ((cooldowns.get(phone) || 0) > Date.now()) {
    return sendJson(res, 429, { error: "کمی صبر کنید و دوباره تلاش کنید" });
  }
  if (!bumpCounter(`send-phone:${phone}`, MAX_SENDS_PER_PHONE_PER_HOUR)) {
    return sendJson(res, 429, { error: "تعداد درخواست کد برای این شماره زیاد شده است" });
  }
  if (!bumpCounter(`send-ip:${ip}`, MAX_SENDS_PER_IP_PER_HOUR)) {
    return sendJson(res, 429, { error: "تعداد درخواست کد زیاد شده است" });
  }
  const code = String(crypto.randomInt(100000, 1000000));
  otps.set(phone, {
    hash: hmacHex(env.OTP_PEPPER, `${phone}:${code}`),
    attempts: 0,
    expiresAt: Date.now() + CODE_TTL_MS,
  });
  cooldowns.set(phone, Date.now() + RESEND_COOLDOWN_MS);

  let ok = false;
  let smsDetail = {};
  try {
    const smsRes = await fetch("https://api.sms.ir/v1/send/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "x-api-key": env.SMSIR_API_KEY,
      },
      body: JSON.stringify({
        mobile: phone,
        templateId: Number(env.SMSIR_TEMPLATE_ID),
        parameters: [{ name: env.SMSIR_CODE_PARAM || "CODE", value: code }],
      }),
    });
    const data = await smsRes.json().catch(() => ({}));
    ok = smsRes.ok && (data.status === undefined || data.status === 1);
    if (!ok) smsDetail = { http: smsRes.status, status: data.status, message: data.message || data.error || "" };
  } catch (e) {
    ok = false;
    smsDetail = { http: 0, message: String(e && e.message || e) };
  }
  if (!ok) {
    otps.delete(phone);
    cooldowns.delete(phone);
    console.error("sms.ir send failed:", JSON.stringify(smsDetail));
    const code = smsDetail.status !== undefined ? smsDetail.status : smsDetail.http;
    return sendJson(res, 502, { error: "ارسال پیامک انجام نشد", code: "smsir-" + code, detail: smsDetail.message || "" });
  }
  return sendJson(res, 200, { ok: true });
}

async function verifyCode(req, res, env) {
  const body = await readBody(req);
  const phone = normalizePhone(body.phone);
  const code = String(body.code || "").replace(/\D/g, "");
  if (!phone || code.length < 4) return sendJson(res, 400, { error: "شماره یا کد درست نیست" });
  if (!env.OTP_PEPPER || !env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    return sendJson(res, 503, { error: "سرور ورود هنوز تنظیم نشده است" });
  }
  const record = otps.get(phone);
  if (!record || record.expiresAt <= Date.now()) {
    otps.delete(phone);
    return sendJson(res, 400, { error: "کد منقضی شده است؛ دوباره درخواست کنید" });
  }
  if (record.attempts >= MAX_VERIFY_ATTEMPTS) {
    otps.delete(phone);
    return sendJson(res, 429, { error: "تلاش‌های ورود زیاد شد؛ دوباره درخواست کنید" });
  }
  const hash = hmacHex(env.OTP_PEPPER, `${phone}:${code}`);
  if (!timingSafeEqual(hash, record.hash)) {
    record.attempts += 1;
    return sendJson(res, 400, { error: "کد تأیید درست نیست" });
  }
  otps.delete(phone);
  const customToken = mintCustomToken(env, phone);
  let session;
  try {
    session = await exchangeCustomToken(env, customToken);
  } catch (e) {
    console.error("token exchange failed:", e.message);
    return sendJson(res, 502, { error: "ورود به سرویس انجام نشد؛ دوباره تلاش کنید" });
  }
  return sendJson(res, 200, {
    ok: true,
    uid: session.localId || `phone_98${phone.slice(1)}`,
    phone,
    idToken: session.idToken,
    refreshToken: session.refreshToken,
    expiresIn: Number(session.expiresIn || 3600),
    isNewUser: !!session.isNewUser,
  });
}

async function refreshToken(req, res, env) {
  const body = await readBody(req);
  const token = String(body.refreshToken || "");
  if (!token) return sendJson(res, 400, { error: "نشست ورود یافت نشد" });
  let data;
  try {
    data = await refreshIdToken(env, token);
  } catch (e) {
    console.error("token refresh failed:", e.message);
    return sendJson(res, 401, { error: "نشست ورود منقضی شده است؛ دوباره وارد شوید" });
  }
  return sendJson(res, 200, {
    ok: true,
    uid: data.user_id,
    idToken: data.id_token,
    refreshToken: data.refresh_token || token,
    expiresIn: Number(data.expires_in || 3600),
  });
}

function createServer(env = process.env) {
  return http.createServer(async (req, res) => { res._req=req; if(req.method==="OPTIONS"){res.writeHead(204,corsHeaders(req));return res.end();}
    try {
      const url = new URL(req.url, "http://localhost");
      if (req.method === "GET" && url.pathname === "/health") {
        return sendJson(res, 200, { ok: true, service: "mafiayab-phone-auth" });
      }
      if (req.method === "POST" && url.pathname === "/send-code") {
        return await sendCode(req, res, env);
      }
      if (req.method === "POST" && url.pathname === "/verify-code") {
        return await verifyCode(req, res, env);
      }
      if (req.method === "POST" && url.pathname === "/refresh-token") {
        return await refreshToken(req, res, env);
      }
      return sendJson(res, 404, { error: "not found" });
    } catch {
      return sendJson(res, 500, { error: "خطای سرور" });
    }
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  createServer().listen(port, () => {
    console.log(`mafiayab-phone-auth listening on ${port}`);
  });
}

module.exports = { normalizePhone, mintCustomToken, exchangeCustomToken, refreshIdToken, createServer, _otps: otps, _hmacHex: hmacHex };
