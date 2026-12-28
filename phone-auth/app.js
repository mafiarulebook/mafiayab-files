// Mafiayab phone login server (Node.js, zero dependencies).
// Runs on Iranian Node hosting (cPanel Setup Node.js App / Passenger)
// and on Darkube/Liara-style PaaS: `npm start`, listens on process.env.PORT.
//
// Flow: app -> POST /send-code {phone} -> SMS.ir verify template SMS
//       app -> POST /verify-code {phone, code} -> {customToken}
//       app -> Firebase signInWithCustomToken(customToken)
//
// Environment variables (set in the hosting panel, never in code/app):
//   SMSIR_API_KEY                 SMS.ir panel API key
//   SMSIR_TEMPLATE_ID             approved SMS.ir template id
//   SMSIR_CODE_PARAM              template parameter name (default CODE)
//   FIREBASE_SERVICE_ACCOUNT_JSON full service-account JSON (one line)
//   OTP_PEPPER                    random long string for code hashing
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

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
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
  } catch {
    ok = false;
  }
  if (!ok) {
    otps.delete(phone);
    cooldowns.delete(phone);
    return sendJson(res, 502, { error: "ارسال پیامک انجام نشد" });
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
  return sendJson(res, 200, { ok: true, customToken });
}

function createServer(env = process.env) {
  return http.createServer(async (req, res) => {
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

module.exports = { normalizePhone, mintCustomToken, createServer, _otps: otps };
