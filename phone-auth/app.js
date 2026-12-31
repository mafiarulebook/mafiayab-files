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
function corsHeaders(req){const o=req&&req.headers&&req.headers.origin;return o&&CORS_ORIGINS.has(o)?{"Access-Control-Allow-Origin":o,"Access-Control-Allow-Methods":"POST, GET, OPTIONS","Access-Control-Allow-Headers":"Content-Type, Authorization","Vary":"Origin"}:{}}
function sendJson(res, status, body, req) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
    ...corsHeaders(res._req),
  });
  res.end(text);
}

function readBody(req, maxBytes) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > (maxBytes || 10 * 1024)) {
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
  if (await profileDisabled(env, session.localId || `phone_98${phone.slice(1)}`, session.idToken)) {
    return sendJson(res, 403, { error: "حساب تو توسط مدیر سایت بسته شده است", code: "account-blocked" });
  }
  await recordLogin(env, session.localId || `phone_98${phone.slice(1)}`, phone).catch(()=>{});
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
  if (data.user_id && await userBlocked(env, data.user_id).catch(()=>false)) {
    return sendJson(res, 403, { error: "حساب تو توسط مدیر سایت بسته شده است", code: "account-blocked" });
  }
  return sendJson(res, 200, {
    ok: true,
    uid: data.user_id,
    idToken: data.id_token,
    refreshToken: data.refresh_token || token,
    expiresIn: Number(data.expires_in || 3600),
  });
}

const FIRESTORE_DOC = "https://firestore.googleapis.com/v1/projects/gen-lang-client-0958476640/databases/ai-studio-android-9eed87e3-6a2d-49db-9ac3-dc419e5a984e/documents/users/";

async function verifyIdToken(env, idToken) {
  const key = env.FIREBASE_API_KEY || DEFAULT_FIREBASE_API_KEY;
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${key}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken }),
  });
  const data = await res.json().catch(() => ({}));
  const user = data.users && data.users[0];
  if (!res.ok || !user || !user.localId) return null;
  let phone = "";
  try {
    const payload = JSON.parse(Buffer.from(String(idToken).split(".")[1], "base64url").toString("utf8"));
    if (payload.user_id === user.localId || payload.sub === user.localId) phone = String(payload.phone || "");
  } catch {}
  return { uid: user.localId, phone };
}

function profileFromDoc(doc, fallbackPhone) {
  const f = (doc && doc.fields) || {};
  const sv = (k) => (f[k] && f[k].stringValue) || "";
  return {
    displayName: sv("displayName"), city: sv("city"),
    age: (f.age && f.age.integerValue) || sv("age"),
    email: sv("email"), mafiaPage: sv("mafiaPage"), instagram: sv("instagram"),
    username: sv("username"), loginEmail: sv("loginEmail"),
    photo: sv("photo"),
    notifUpdates: !(f.notifUpdates && f.notifUpdates.booleanValue === false),
    twoFactor: !!(f.twoFactor && f.twoFactor.booleanValue),
    disabled: !!(f.disabled && f.disabled.booleanValue),
    blocked: !!(f.blocked && f.blocked.booleanValue),
    tokens: Number((f.tokens && f.tokens.integerValue) || 0),
    welcomeTokensGranted: !!(f.welcomeTokensGranted && f.welcomeTokensGranted.booleanValue),
    createdAt: (f.createdAt && (f.createdAt.timestampValue || f.createdAt.stringValue)) || "",
    lastLoginAt: (f.lastLoginAt && (f.lastLoginAt.timestampValue || f.lastLoginAt.stringValue)) || "",
    loginCount: Number((f.loginCount && f.loginCount.integerValue) || 0),
    mobileNumber: sv("mobileNumber") || sv("phoneNumber") || fallbackPhone || "",
    mergedInto: sv("mergedInto"), mergedFrom: sv("mergedFrom"),
  };
}

async function firestoreDoc(uid, idToken, method, fields, maskKeys) {
  let url = FIRESTORE_DOC + encodeURIComponent(uid);
  if (maskKeys) url += "?" + maskKeys.map((k) => "updateMask.fieldPaths=" + k).join("&");
  const res = await fetch(url, {
    method,
    headers: { Authorization: "Bearer " + idToken, "Content-Type": "application/json" },
    body: fields ? JSON.stringify({ fields }) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, data };
}

async function getProfile(req, res, env) {
  const body = await readBody(req);
  const auth = body.idToken && await verifyIdToken(env, String(body.idToken));
  if (!auth) return sendJson(res, 401, { error: "نشست ورود معتبر نیست؛ دوباره وارد شوید", code: "auth-invalid" });
  let r = await firestoreDoc(auth.uid, String(body.idToken), "GET");
  if (r.status === 404) {
    const now = new Date().toISOString();
    const fields = {
      userId: { stringValue: auth.uid },
      username: { stringValue: auth.phone ? "user" + auth.phone.replace(/\D/g, "").slice(-10) : "user" + auth.uid.slice(0,10).toLowerCase() },
      displayName: { stringValue: "" }, mobileNumber: { stringValue: auth.phone },
      email: { stringValue: "" }, phoneNumber: { stringValue: auth.phone },
      createdAt: { timestampValue: now }, updatedAt: { timestampValue: now },
    };
    r = await firestoreDoc(auth.uid, String(body.idToken), "PATCH", fields);
  }
  if (!r.ok) return sendJson(res, 502, { error: "خواندن پروفایل انجام نشد", code: "firestore-" + r.status });
  if (await grantWelcomeTokens(env, auth.uid, r.data).catch(() => false)) {
    const r2 = await firestoreDoc(auth.uid, String(body.idToken), "GET");
    if (r2.ok) r = r2;
  }
  const prof = profileFromDoc(r.data, auth.phone);
  if (prof.blocked || prof.disabled) return sendJson(res, 403, { error: "حساب تو توسط مدیر سایت بسته شده است", code: "account-blocked" });
  prof.isAdmin = await isAdminUid(env, auth.uid);
  return sendJson(res, 200, { ok: true, profile: prof });
}

async function saveProfile(req, res, env) {
  const body = await readBody(req);
  const auth = body.idToken && await verifyIdToken(env, String(body.idToken));
  if (!auth) return sendJson(res, 401, { error: "نشست ورود معتبر نیست؛ دوباره وارد شوید", code: "auth-invalid" });
  const p = body.profile || {};
  const str = (v, max) => String(v == null ? "" : v).trim().slice(0, max);
  const age = p.age === null || p.age === "" || p.age === undefined ? null : Number(p.age);
  if (age !== null && (!Number.isInteger(age) || age < 5 || age > 120)) {
    return sendJson(res, 400, { error: "سن درست نیست", code: "age-invalid" });
  }
  const email = str(p.email, 140);
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    return sendJson(res, 400, { error: "ایمیل درست نیست", code: "email-invalid" });
  }
  const fields = {
    displayName: { stringValue: str(p.displayName, 140) },
    city: { stringValue: str(p.city, 140) },
    age: age === null ? { nullValue: null } : { integerValue: String(age) },
    email: { stringValue: email },
    mafiaPage: { stringValue: str(p.mafiaPage, 140) },
    instagram: { stringValue: str(p.instagram, 140) },
    updatedAt: { timestampValue: new Date().toISOString() },
  };
  let r = await firestoreDoc(auth.uid, String(body.idToken), "PATCH", fields, Object.keys(fields));
  if (!r.ok) {
    const err = (r.data && r.data.error) || {};
    console.error("profile save failed:", r.status, err.status || "");
    return sendJson(res, 502, { error: "ذخیره پروفایل انجام نشد", code: "firestore-" + (err.status || r.status) });
  }
  return sendJson(res, 200, { ok: true, profile: profileFromDoc(r.data, auth.phone) });
}


// --- username/password (same Firebase Auth account as app) + favorites ---
const FS_BASE="https://firestore.googleapis.com/v1/projects/gen-lang-client-0958476640/databases/ai-studio-android-9eed87e3-6a2d-49db-9ac3-dc419e5a984e/documents";
let adminTok=null,adminExp=0;
async function adminToken(env){
  if(adminTok&&adminExp>Date.now()+60000)return adminTok;
  const sa=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now=Math.floor(Date.now()/1000);
  const input=base64Url(JSON.stringify({alg:"RS256",typ:"JWT"}))+"."+base64Url(JSON.stringify({iss:sa.client_email,scope:"https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase https://www.googleapis.com/auth/cloud-platform",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600}));
  const signer=crypto.createSign("RSA-SHA256");signer.update(input);
  const jwt=input+"."+base64Url(signer.sign(sa.private_key));
  const res=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion:jwt}).toString()});
  const d=await res.json().catch(()=>({}));
  if(!res.ok||!d.access_token)throw new Error("admin token failed "+res.status);
  adminTok=d.access_token;adminExp=Date.now()+(d.expires_in||3600)*1000;return adminTok;
}
async function findUserByUsername(env,username){
  username=String(username||"").trim().toLowerCase().replace(/^@/,"");
  const tok=await adminToken(env);
  const out=new Map();
  for(const field of ["usernameLower","username"]){
    const res=await fetch(FS_BASE+":runQuery",{method:"POST",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({structuredQuery:{from:[{collectionId:"users"}],where:{fieldFilter:{field:{fieldPath:field},op:"EQUAL",value:{stringValue:username}}},limit:5}})});
    const d=await res.json().catch(()=>[]);
    if(res.ok&&Array.isArray(d))for(const x of d)if(x.document){const uid=x.document.name.split("/").pop();out.set(uid,{uid,profile:profileFromDoc(x.document,"")});}
  }
  return [...out.values()].filter(u=>String(u.profile.username||"").toLowerCase()===username);
}
const normPhone=v=>{const d=String(v||"").replace(/\D/g,"");return d?d.slice(-10):""};
function samePerson(a,b,authPhone){
  const emails=x=>[x.email,x.loginEmail].map(v=>String(v||"").trim().toLowerCase()).filter(v=>v&&!v.endsWith("@users.mafiayab.ir"));
  if(emails(a).some(e=>emails(b).includes(e)))return true;
  const pa=normPhone(a.mobileNumber)||normPhone(authPhone),pb=normPhone(b.mobileNumber);
  if(pa&&pb&&pa===pb)return true;
  return false;
}
async function suggestUsername(env,username){
  for(const cand of [username+"1",username+"_1",username+".1",username+"2",username+"_mafia"]){
    if(cand.length>30)continue;
    const f=await findUserByUsername(env,cand).catch(()=>[]);
    if(!f.length)return cand;
  }
  return "";
}
async function identity(env,path,body){
  const key=env.FIREBASE_API_KEY||DEFAULT_FIREBASE_API_KEY;
  const res=await fetch(`https://identitytoolkit.googleapis.com/v1/${path}?key=${key}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const d=await res.json().catch(()=>({}));return{status:res.status,ok:res.ok,data:d};
}
const synthEmail=u=>u+"@users.mafiayab.ir";
async function setPassword(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});
  const username=String(body.username||"").trim().toLowerCase().replace(/^@/,"");
  const password=String(body.password||"");
  if(!/^[a-z0-9._]{3,30}$/.test(username))return sendJson(res,400,{error:"نام کاربری باید ۳ تا ۳۰ حرف انگلیسی، عدد، نقطه یا زیرخط باشد",code:"username-invalid"});
  if(password.length<6)return sendJson(res,400,{error:"رمز عبور حداقل ۶ حرف باشد",code:"password-weak"});
  const cur=await firestoreDoc(auth.uid,String(body.idToken),"GET");
  const prof=cur.ok?profileFromDoc(cur.data,auth.phone):{};
  const usernameOnly=body.mode==="username-only";
  const taken=(await findUserByUsername(env,username).catch(()=>[])).filter(u=>u.uid!==auth.uid);
  let claimedUsername=false;
  if(taken.length){
    const isOwn=u=>samePerson(prof,u.profile,auth.phone)||u.profile.mergedInto===auth.uid||prof.mergedInto===u.uid||u.profile.mergedFrom===auth.uid;
    const own=taken.find(isOwn);
    if(own&&usernameOnly&&taken.every(isOwn)){
      // Current account is phone-verified and matches the other account by
      // email/phone: claim the username for this account. The old account
      // keeps its profile/favorites; only its username fields are cleared.
      for(const u of taken){
        const w=await fsAdminPatchPath(env,"users/"+encodeURIComponent(u.uid),{
          username:{stringValue:""},usernameLower:{stringValue:""},
          usernameTransferredTo:{stringValue:auth.uid},
          updatedAt:{timestampValue:new Date().toISOString()}});
        if(!w.ok)return sendJson(res,502,{error:"انتقال نام کاربری انجام نشد",code:"username-claim-failed",detail:"firestore-"+w.status});
      }
      claimedUsername=true;
    }else if(own){
      const mergeEmail=[own.profile.loginEmail,own.profile.email,prof.email].map(v=>String(v||"").trim().toLowerCase()).find(v=>v&&!v.endsWith("@users.mafiayab.ir"))||"";
      const mergeLoginEmail=String(own.profile.loginEmail||"").trim().toLowerCase()||synthEmail(username);
      return sendJson(res,409,{error:"این نام کاربری روی حساب قبلی خودت است؛ رمز آن حساب را بزن تا دو حساب یکی شوند، یا «فقط با نام کاربری ادامه بده» را بزن تا نام کاربری به همین حساب منتقل شود.",code:"username-own-other",canMerge:true,canUsernameOnly:true,mergeEmail,mergeLoginEmail,username});
    }else{
      const suggestion=await suggestUsername(env,username);
      return sendJson(res,409,{error:"این نام کاربری گرفته شده است؛ یکی دیگر انتخاب کن"+(suggestion?("، مثلاً «"+suggestion+"»"):""),code:"username-taken",suggestion});
    }
  }
  const contactEmail=(prof.email&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(prof.email)&&!prof.email.endsWith("@users.mafiayab.ir"))?prof.email:"";
  let email=usernameOnly?synthEmail(username):(contactEmail||synthEmail(username));
  // Admin update (service account): client accounts:update is blocked by
  // email-change verification for phone/custom-token users. In
  // username-only mode the synthetic email may still belong to the old
  // account's Auth record, so fall back to a unique synthetic variant;
  // login by username reads loginEmail from the profile either way.
  const uidTag=String(auth.uid).toLowerCase().replace(/[^a-z0-9]/g,"").slice(-6);
  const emailCands=usernameOnly?[email,synthEmail(username+"."+uidTag),synthEmail(username+".2"),synthEmail(username+".3")]:[email];
  let up=null;
  for(const cand of emailCands){
    try{
      const tok=await adminToken(env);
      const r=await fetch("https://identitytoolkit.googleapis.com/v1/projects/gen-lang-client-0958476640/accounts:update",{method:"POST",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({localId:auth.uid,email:cand,password,emailVerified:true})});
      up={status:r.status,ok:r.ok,data:await r.json().catch(()=>({}))};
    }catch(e){up={status:0,ok:false,data:{error:{message:String(e.message||e)}}}}
    if(up.ok){email=cand;break}
    const m=(up.data.error&&up.data.error.message)||"";
    if(!(m.includes("EMAIL_EXISTS")||m.includes("already exists")))break;
  }
  if(!up.ok){
    const m=(up.data.error&&up.data.error.message)||"";
    if(m.includes("EMAIL_EXISTS")||m.includes("already exists"))return sendJson(res,409,{error:"این ایمیل روی حساب دیگری (احتمالاً حساب اپ) ثبت شده است. می‌توانی فقط با نام کاربری ادامه بدهی یا دو حساب را یکی کنی.",code:"email-exists",canUsernameOnly:!usernameOnly,canMerge:!!contactEmail});
    console.error("set password failed",up.status,m);
    return sendJson(res,502,{error:"ثبت رمز انجام نشد",code:"identity-"+up.status,detail:m});
  }
  const relogin=await identity(env,"accounts:signInWithPassword",{email,password,returnSecureToken:true});
  if(relogin.ok)up.data={idToken:relogin.data.idToken,refreshToken:relogin.data.refreshToken,expiresIn:relogin.data.expiresIn};
  const fields={username:{stringValue:username},usernameLower:{stringValue:username},loginEmail:{stringValue:email},updatedAt:{timestampValue:new Date().toISOString()}};
  if(!usernameOnly)fields.email={stringValue:email};
  else if(contactEmail)fields.email={stringValue:contactEmail};
  await fsAdminPatch(env,auth.uid,fields);
  return sendJson(res,200,{ok:true,username,email,loginEmail:email,usernameOnly,claimedUsername,uid:auth.uid,idToken:up.data.idToken,refreshToken:up.data.refreshToken,expiresIn:Number(up.data.expiresIn||3600)});
}

async function fsAdminGet(env,path){
  const tok=await adminToken(env);
  const res=await fetch(FS_BASE+"/"+path,{headers:{Authorization:"Bearer "+tok}});
  const data=await res.json().catch(()=>({}));return{status:res.status,ok:res.ok,data};
}
async function fsAdminPatchPath(env,path,fields){
  const tok=await adminToken(env);
  const url=FS_BASE+"/"+path+"?"+Object.keys(fields).map(k=>"updateMask.fieldPaths="+k).join("&");
  const res=await fetch(url,{method:"PATCH",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({fields})});
  const data=await res.json().catch(()=>({}));return{status:res.status,ok:res.ok,data};
}
// Merge current (phone) account into existing email account after proving
// ownership of BOTH: current idToken + existing account password.
async function mergeAccount(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});
  const email=String(body.email||"").trim().toLowerCase();
  const password=String(body.password||"");
  const username=String(body.username||"").trim().toLowerCase().replace(/^@/,"");
  const newPassword=String(body.newPassword||"");
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||!password)return sendJson(res,400,{error:"ایمیل و رمز حساب قبلی را وارد کن",code:"merge-invalid"});
  if(username&&!/^[a-z0-9._]{3,30}$/.test(username))return sendJson(res,400,{error:"نام کاربری درست نیست",code:"username-invalid"});
  if(newPassword&&newPassword.length<6)return sendJson(res,400,{error:"رمز جدید حداقل ۶ حرف باشد",code:"password-weak"});
  const ip=String(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"unknown").split(",")[0].trim();
  if(!bumpCounter(`merge-ip:${ip}`,10))return sendJson(res,429,{error:"تلاش زیاد شد؛ کمی صبر کن",code:"merge-rate"});
  // Contact email may differ from Auth login email (synthetic username email
  // or Google account). Try every candidate for the username's account.
  const cand=new Set([String(body.loginEmail||"").trim().toLowerCase(),email]);
  if(username){
    cand.add(synthEmail(username));
    const found=await findUserByUsername(env,username).catch(()=>[]);
    for(const u of found){if(u.profile.loginEmail)cand.add(String(u.profile.loginEmail).trim().toLowerCase());if(u.profile.email)cand.add(String(u.profile.email).trim().toLowerCase());}
  }
  let sign=null,lastErr="";
  for(const em of cand){
    if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em))continue;
    const r=await identity(env,"accounts:signInWithPassword",{email:em,password,returnSecureToken:true});
    if(r.ok){sign=r;break}
    lastErr=(r.data&&r.data.error&&r.data.error.message)||("HTTP "+r.status);
  }
  if(!sign)return sendJson(res,401,{error:"ادغام انجام نشد؛ رمز حساب قبلی قبول نشد. اگر حساب قبلی با گوگل ساخته شده و رمز ندارد، «فقط با نام کاربری ادامه بده» را بزن.",code:"merge-password-invalid",detail:String(lastErr).slice(0,120)});
  const targetUid=sign.data.localId;
  if(targetUid===auth.uid)return sendJson(res,200,{ok:true,merged:false,uid:targetUid,email,idToken:sign.data.idToken,refreshToken:sign.data.refreshToken,expiresIn:Number(sign.data.expiresIn||3600)});
  if(username){const taken=await findUserByUsername(env,username).catch(()=>[]);
    if(taken.some(u=>u.uid!==auth.uid&&u.uid!==targetUid)){const suggestion=await suggestUsername(env,username);return sendJson(res,409,{error:"این نام کاربری گرفته شده است؛ یکی دیگر انتخاب کن"+(suggestion?("، مثلاً «"+suggestion+"»"):""),code:"username-taken",suggestion});}}
  const [curDoc,tgtDoc,curFav,tgtFav]=await Promise.all([
    fsAdminGet(env,"users/"+encodeURIComponent(auth.uid)),
    fsAdminGet(env,"users/"+encodeURIComponent(targetUid)),
    fsAdminGet(env,"user_likes/"+encodeURIComponent(auth.uid)),
    fsAdminGet(env,"user_likes/"+encodeURIComponent(targetUid))]);
  const cur=curDoc.ok?profileFromDoc(curDoc.data,auth.phone):{};
  const tgt=tgtDoc.ok?profileFromDoc(tgtDoc.data,""):{};
  const pick=(a,b)=>a||b||"";
  const fields={
    userId:{stringValue:targetUid},
    username:{stringValue:(username||tgt.username||cur.username||"").toLowerCase()},usernameLower:{stringValue:(username||tgt.username||cur.username||"").toLowerCase()},
    displayName:{stringValue:pick(tgt.displayName,cur.displayName)},
    city:{stringValue:pick(tgt.city,cur.city)},
    email:{stringValue:email},loginEmail:{stringValue:email},
    mafiaPage:{stringValue:pick(tgt.mafiaPage,cur.mafiaPage)},
    instagram:{stringValue:pick(tgt.instagram,cur.instagram)},
    mobileNumber:{stringValue:pick(cur.mobileNumber,tgt.mobileNumber)},
    phoneNumber:{stringValue:pick(cur.mobileNumber,tgt.mobileNumber)},
    photo:{stringValue:pick(tgt.photo,cur.photo)},
    mergedFrom:{stringValue:auth.uid},
    updatedAt:{timestampValue:new Date().toISOString()}};
  const age=tgt.age||cur.age;
  if(age)fields.age={integerValue:String(parseInt(age,10))};
  const w=await fsAdminPatchPath(env,"users/"+encodeURIComponent(targetUid),fields);
  if(!w.ok)return sendJson(res,502,{error:"ادغام پروفایل انجام نشد",code:"firestore-"+w.status});
  const items=[...new Set([...(tgtFav.ok?arrVals(tgtFav.data,"items"):[]),...(curFav.ok?arrVals(curFav.data,"items"):[])])];
  const dislikes=[...new Set([...(tgtFav.ok?arrVals(tgtFav.data,"dislikeItems"):[]),...(curFav.ok?arrVals(curFav.data,"dislikeItems"):[])])].filter(x=>!items.includes(x));
  await fsAdminPatchPath(env,"user_likes/"+encodeURIComponent(targetUid),{
    items:{arrayValue:{values:items.map(v=>({stringValue:v}))}},
    dislikeItems:{arrayValue:{values:dislikes.map(v=>({stringValue:v}))}}});
  await fsAdminPatchPath(env,"users/"+encodeURIComponent(auth.uid),{
    mergedInto:{stringValue:targetUid},updatedAt:{timestampValue:new Date().toISOString()}});
  let session={idToken:sign.data.idToken,refreshToken:sign.data.refreshToken,expiresIn:sign.data.expiresIn};
  if(newPassword){
    const tok=await adminToken(env);
    const r=await fetch("https://identitytoolkit.googleapis.com/v1/projects/gen-lang-client-0958476640/accounts:update",{method:"POST",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({localId:targetUid,password:newPassword})});
    if(r.ok){const rel=await identity(env,"accounts:signInWithPassword",{email,password:newPassword,returnSecureToken:true});
      if(rel.ok)session={idToken:rel.data.idToken,refreshToken:rel.data.refreshToken,expiresIn:rel.data.expiresIn};}
  }
  return sendJson(res,200,{ok:true,merged:true,uid:targetUid,email,username:fields.username.stringValue,
    phone:fields.mobileNumber.stringValue,favorites:items.length,
    idToken:session.idToken,refreshToken:session.refreshToken,expiresIn:Number(session.expiresIn||3600)});
}
async function loginPassword(req,res,env){
  const body=await readBody(req);
  const username=String(body.username||"").trim().toLowerCase().replace(/^@/,"");
  const password=String(body.password||"");
  if(!username||!password)return sendJson(res,400,{error:"نام کاربری و رمز عبور را وارد کن"});
  const ip=String(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"unknown").split(",")[0].trim();
  if(!bumpCounter(`pwlogin-ip:${ip}`,30))return sendJson(res,429,{error:"تلاش ورود زیاد شد؛ کمی صبر کن"});
  let email=username.includes("@")?username:"",phone="";
  if(!email){
    const found=await findUserByUsername(env,username).catch(()=>[]);
    if(found.length){email=found[0].profile.loginEmail||found[0].profile.email||synthEmail(username);phone=found[0].profile.mobileNumber||""}
    else email=synthEmail(username);
  }
  const r=await identity(env,"accounts:signInWithPassword",{email,password,returnSecureToken:true});
  if(!r.ok)return sendJson(res,401,{error:"نام کاربری یا رمز عبور درست نیست",code:"login-invalid"});
  if(await profileDisabled(env,r.data.localId,r.data.idToken))return sendJson(res,403,{error:"حساب تو توسط مدیر سایت بسته شده است",code:"account-blocked"});
  await recordLogin(env,r.data.localId,phone).catch(()=>{});
  if(!phone){const cur=await firestoreDoc(r.data.localId,r.data.idToken,"GET");if(cur.ok)phone=profileFromDoc(cur.data,"").mobileNumber}
  return sendJson(res,200,{ok:true,uid:r.data.localId,phone,email,idToken:r.data.idToken,refreshToken:r.data.refreshToken,expiresIn:Number(r.data.expiresIn||3600)});
}

async function forgotPassword(req,res,env){
  const body=await readBody(req);
  const input=String(body.username||body.email||"").trim().toLowerCase().replace(/^@/,"");
  if(!input)return sendJson(res,400,{error:"نام کاربری یا ایمیلت را وارد کن",code:"input-required"});
  const ip=String(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"unknown").split(",")[0].trim();
  if(!bumpCounter(`forgot-ip:${ip}`,10)||!bumpCounter(`forgot-id:${input}`,5))
    return sendJson(res,429,{error:"درخواست بازیابی زیاد شد؛ کمی صبر کن و دوباره تلاش کن",code:"rate-limited"});
  const realEmail=e=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e||"")&&!String(e).endsWith("@users.mafiayab.ir");
  let email="";
  if(input.includes("@")){ if(realEmail(input))email=input; }
  else{
    const found=await findUserByUsername(env,input).catch(()=>[]);
    if(found.length){
      const prof=found[0].profile||{};
      email=[prof.email,prof.loginEmail].map(v=>String(v||"").trim().toLowerCase()).find(realEmail)||"";
    }
  }
  if(!email)return sendJson(res,200,{ok:true,sent:false,code:"no-real-email",
    message:"برای این حساب ایمیل واقعی ثبت نشده تا لینک بازیابی بفرستیم. راه زاپاس: بالای همین صفحه با شماره موبایلت کد پیامکی بگیر و وارد شو، بعد در «مشخصات من» رمز تازه بگذار."});
  const r=await identity(env,"accounts:sendOobCode",{requestType:"PASSWORD_RESET",email});
  if(!r.ok){
    const m=(r.data&&r.data.error&&r.data.error.message)||"";
    if(m.includes("EMAIL_NOT_FOUND"))return sendJson(res,200,{ok:true,sent:false,code:"no-real-email",
      message:"حسابی با این ایمیل پیدا نشد. ایمیل را کنترل کن، یا با شماره موبایلت کد پیامکی بگیر و وارد شو و بعد رمز تازه بگذار."});
    console.error("forgot password failed",r.status,m);
    return sendJson(res,502,{error:"ارسال لینک بازیابی انجام نشد؛ کمی بعد دوباره تلاش کن یا با کد پیامکی وارد شو",code:"reset-send-failed"});
  }
  return sendJson(res,200,{ok:true,sent:true,code:"reset-sent",
    message:"لینک بازیابی رمز به ایمیلت فرستاده شد ✅ ایمیلت (و پوشه اسپم/هرزنامه) را باز کن، روی لینک بزن و رمز تازه بگذار؛ بعد با رمز تازه وارد شو."});
}

async function fsDoc(path,idToken,method,fields,mask){
  let url=FS_BASE+"/"+path;
  if(mask)url+="?"+mask.map(k=>"updateMask.fieldPaths="+k).join("&");
  const res=await fetch(url,{method,headers:{Authorization:"Bearer "+idToken,"Content-Type":"application/json"},body:fields?JSON.stringify({fields}):undefined});
  const data=await res.json().catch(()=>({}));return{status:res.status,ok:res.ok,data};
}
const arrVals=(doc,k)=>(((doc&&doc.fields&&doc.fields[k]&&doc.fields[k].arrayValue&&doc.fields[k].arrayValue.values)||[]).map(v=>v.stringValue).filter(Boolean));
async function getFavorites(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"نشست ورود معتبر نیست",code:"auth-invalid"});
  const r=await fsDoc("user_likes/"+encodeURIComponent(auth.uid),String(body.idToken),"GET");
  if(r.status===404)return sendJson(res,200,{ok:true,items:[],dislikeItems:[]});
  if(!r.ok)return sendJson(res,502,{error:"خواندن علاقه‌مندی‌ها انجام نشد",code:"firestore-"+r.status});
  return sendJson(res,200,{ok:true,items:arrVals(r.data,"items"),dislikeItems:arrVals(r.data,"dislikeItems")});
}
async function toggleFavorite(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"برای علاقه‌مندی اول وارد حساب شو",code:"auth-invalid"});
  const itemKey=String(body.itemKey||"").trim().slice(0,200);
  if(!/^(page_|role_|scenario_|card_|multiverse_).+/.test(itemKey))return sendJson(res,400,{error:"آیتم درست نیست",code:"item-invalid"});
  const tok=String(body.idToken);
  const cur=await fsDoc("user_likes/"+encodeURIComponent(auth.uid),tok,"GET");
  let items=cur.ok?arrVals(cur.data,"items"):[];
  let dislikes=cur.ok?arrVals(cur.data,"dislikeItems"):[];
  const was=items.includes(itemKey),wasDis=dislikes.includes(itemKey);
  items=was?items.filter(x=>x!==itemKey):[...items,itemKey];
  dislikes=dislikes.filter(x=>x!==itemKey);
  const fields={items:{arrayValue:{values:items.map(v=>({stringValue:v}))}},dislikeItems:{arrayValue:{values:dislikes.map(v=>({stringValue:v}))}}};
  const w=await fsDoc("user_likes/"+encodeURIComponent(auth.uid),tok,"PATCH",fields,Object.keys(fields));
  if(!w.ok)return sendJson(res,502,{error:"ذخیره علاقه‌مندی انجام نشد",code:"firestore-"+w.status});
  // like counter, same shape as app likes/{itemKey}
  const like=await fsDoc("likes/"+encodeURIComponent(itemKey),tok,"GET");
  const cnt=like.ok?Number((like.data.fields&&like.data.fields.count&&like.data.fields.count.integerValue)||0):0;
  const dcnt=like.ok?Number((like.data.fields&&like.data.fields.dislikeCount&&like.data.fields.dislikeCount.integerValue)||0):0;
  await fsDoc("likes/"+encodeURIComponent(itemKey),tok,"PATCH",{count:{integerValue:String(Math.max(0,cnt+(was?-1:1)))},dislikeCount:{integerValue:String(Math.max(0,dcnt+(wasDis?-1:0)))}},["count","dislikeCount"]);
  return sendJson(res,200,{ok:true,items,dislikeItems:dislikes,liked:!was});
}


const validItemKey=k=>/^(page_|role_|scenario_|card_|multiverse_).+/.test(k);
async function reactionState(env,itemKey,uid){
  const like=await fsAdminGet(env,"likes/"+encodeURIComponent(itemKey));
  const f=(like&&like.data&&like.data.fields)||{};
  let liked=false,disliked=false;
  if(uid){const u=await fsAdminGet(env,"user_likes/"+encodeURIComponent(uid));liked=arrVals(u&&u.data,"items").includes(itemKey);disliked=arrVals(u&&u.data,"dislikeItems").includes(itemKey);}
  const likeCount=Number((f.count&&f.count.integerValue)||0),dislikeCount=Number((f.dislikeCount&&f.dislikeCount.integerValue)||0);
  return {ok:true,likeCount,dislikeCount,score:likeCount-dislikeCount,liked,disliked};
}
async function getReaction(req,res,env){
  const body=await readBody(req);const itemKey=String(body.itemKey||"").trim().slice(0,200);
  if(!validItemKey(itemKey))return sendJson(res,400,{error:"آیتم درست نیست",code:"item-invalid"});
  let uid="";if(body.idToken){const auth=await verifyIdToken(env,String(body.idToken));if(auth)uid=auth.uid;}
  return sendJson(res,200,await reactionState(env,itemKey,uid));
}


async function deleteVote(req,res,env){
  const body=await readBody(req);
  const cafeId=String(body.cafeId||"").trim().toLowerCase().slice(0,60);
  const voterId=String(body.voterId||"").trim().slice(0,60);
  if(!/^[a-z0-9._]{1,30}$/.test(cafeId)||!/^v[a-z0-9]{10,40}$/.test(voterId))
    return sendJson(res,400,{error:"درخواست درست نیست",code:"vote-invalid"});
  const path="cafe_votes/"+encodeURIComponent(cafeId+"_"+voterId);
  const cur=await fsAdminGet(env,path);
  if(cur&&cur.ok){
    const owner=cur.data&&cur.data.fields&&cur.data.fields.voterId&&cur.data.fields.voterId.stringValue;
    if(owner!==voterId)return sendJson(res,403,{error:"این رأی مال تو نیست",code:"vote-not-owner"});
    const tok=await adminToken(env);
    const r=await fetch(FS_BASE+"/"+path,{method:"DELETE",headers:{Authorization:"Bearer "+tok}});
    if(!r.ok)return sendJson(res,502,{error:"حذف رأی انجام نشد",code:"firestore-"+r.status});
  }
  return sendJson(res,200,{ok:true,deleted:true});
}

async function topRoleReactions(req,res,env){
  await readBody(req).catch(()=>({}));
  const tok=await adminToken(env);
  const roles=[],pages=[],scenarios=[],cards=[];let pageToken="";
  for(let i=0;i<10;i++){
    const url=FS_BASE+"/likes?pageSize=300"+(pageToken?"&pageToken="+encodeURIComponent(pageToken):"");
    const r=await fetch(url,{headers:{Authorization:"Bearer "+tok}});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)return sendJson(res,502,{error:"خواندن امتیاز نقش‌ها انجام نشد",code:"firestore-"+r.status});
    for(const doc of (d.documents||[])){
      let key="";try{key=decodeURIComponent(String(doc.name||"").split("/").pop()||"")}catch(e){}
      const f=doc.fields||{};
      const likeCount=Number((f.count&&f.count.integerValue)||0);
      const dislikeCount=Number((f.dislikeCount&&f.dislikeCount.integerValue)||0);
      if(key.startsWith("role_"))roles.push({name:key.slice(5),likeCount,dislikeCount,score:likeCount-dislikeCount});
      else if(key.startsWith("page_"))pages.push({handle:key.slice(5),likeCount,dislikeCount,score:likeCount-dislikeCount});
      else if(key.startsWith("scenario_"))scenarios.push({name:key.slice(9),likeCount,dislikeCount,score:likeCount-dislikeCount});
      else if(key.startsWith("card_"))cards.push({name:key.slice(5),likeCount,dislikeCount,score:likeCount-dislikeCount});
    }
    pageToken=d.nextPageToken||"";if(!pageToken)break;
  }
  roles.sort((a,b)=>b.score-a.score||b.likeCount-a.likeCount||a.name.localeCompare(b.name,"fa"));
  pages.sort((a,b)=>b.score-a.score||b.likeCount-a.likeCount);
  scenarios.sort((a,b)=>b.score-a.score||b.likeCount-a.likeCount||a.name.localeCompare(b.name,"fa"));
  cards.sort((a,b)=>b.score-a.score||b.likeCount-a.likeCount||a.name.localeCompare(b.name,"fa"));
  return sendJson(res,200,{ok:true,roles:roles.slice(0,50),pages:pages.slice(0,500),scenarios:scenarios.slice(0,100),cards:cards.slice(0,100)});
}


const POLL_CATS=["scenario","player","role","cafe","moderator"];
async function pollIdentity(env,body){
  if(body.idToken){const auth=await verifyIdToken(env,String(body.idToken));if(auth)return "u:"+auth.uid;}
  const v=String(body.voterId||"").trim();
  return /^v[a-z0-9]{10,40}$/.test(v)?"g:"+v:"";
}
async function pollResults(env,mineKey){
  const tok=await adminToken(env);
  const results={};POLL_CATS.forEach(c=>results[c]=[]);
  const agg={};let mine={},pageToken="";
  for(let i=0;i<10;i++){
    const url=FS_BASE+"/poll_votes?pageSize=300"+(pageToken?"&pageToken="+encodeURIComponent(pageToken):"");
    const r=await fetch(url,{headers:{Authorization:"Bearer "+tok}});
    if(r.status===404)break;
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error("firestore-"+r.status);
    for(const doc of (d.documents||[])){
      const f=doc.fields||{};
      const cat=f.category&&f.category.stringValue,voter=f.voterKey&&f.voterKey.stringValue;
      if(!POLL_CATS.includes(cat))continue;
      let sels=[];
      try{sels=JSON.parse((f.selectionsJson&&f.selectionsJson.stringValue)||"[]")}catch(e){}
      if(!Array.isArray(sels)||!sels.length){
        const key=f.candidateKey&&f.candidateKey.stringValue,label=f.candidateLabel&&f.candidateLabel.stringValue;
        if(key&&label)sels=[{key,label,score:1}];
      }
      sels=sels.filter(x=>x&&x.key&&x.label).slice(0,3).map(x=>({key:String(x.key).slice(0,120),label:String(x.label).slice(0,120),score:Math.min(10,Math.max(1,parseInt(x.score,10)||1))}));
      for(const sel of sels){
        const id=cat+"|"+sel.key;
        agg[id]=agg[id]||{key:sel.key,label:sel.label,votes:0,score:0};
        agg[id].votes++;agg[id].score+=sel.score;agg[id].label=sel.label;
      }
      if(mineKey&&voter===mineKey)mine[cat]={selections:sels,voterName:(f.voterName&&f.voterName.stringValue)||""};
    }
    pageToken=d.nextPageToken||"";if(!pageToken)break;
  }
  for(const id of Object.keys(agg)){const cat=id.split("|")[0];results[cat].push(agg[id]);}
  POLL_CATS.forEach(c=>results[c].sort((a,b)=>b.score-a.score||b.votes-a.votes||a.label.localeCompare(b.label,"fa")));
  return {results,mine};
}
async function getPolls(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const id=await pollIdentity(env,body);
  try{const d=await pollResults(env,id);return sendJson(res,200,{ok:true,...d});}
  catch(e){return sendJson(res,502,{error:"خواندن رأی‌گیری انجام نشد",code:String(e.message||"polls")});}
}
async function votePoll(req,res,env){
  const body=await readBody(req);
  const cat=String(body.category||"");
  let sels=Array.isArray(body.selections)?body.selections:[];
  if(!sels.length&&body.candidateKey)sels=[{key:body.candidateKey,label:body.candidateLabel,score:1}];
  sels=sels.slice(0,3).map(x=>({key:String((x&&x.key)||"").trim().slice(0,120),label:String((x&&x.label)||"").trim().slice(0,120),score:parseInt(x&&x.score,10)}));
  const keys=new Set(sels.map(x=>x.key));
  if(!POLL_CATS.includes(cat)||sels.length!==3||keys.size!==3||sels.some(x=>!x.key||!x.label||/[<>]/.test(x.key+x.label)||!(x.score>=1&&x.score<=10)))
    return sendJson(res,400,{error:"سه انتخاب متفاوت با امتیاز ۱ تا ۱۰ لازم است",code:"poll-invalid"});
  const voterKey=await pollIdentity(env,body);
  if(!voterKey)return sendJson(res,400,{error:"شناسه رأی‌دهنده درست نیست",code:"poll-voter"});
  const voterName=String(body.voterName||"").replace(/[<>]/g,"").trim().slice(0,60);
  const docId=cat+"_"+crypto.createHash("sha256").update(voterKey).digest("hex").slice(0,40);
  const tok=await adminToken(env);
  const fields={category:{stringValue:cat},candidateKey:{stringValue:sels[0].key},candidateLabel:{stringValue:sels[0].label},selectionsJson:{stringValue:JSON.stringify(sels)},voterKey:{stringValue:voterKey},voterName:{stringValue:voterName},updatedAt:{timestampValue:new Date().toISOString()}};
  const mask=Object.keys(fields).map(k=>"updateMask.fieldPaths="+k).join("&");
  const r=await fetch(FS_BASE+"/poll_votes/"+docId+"?"+mask,{method:"PATCH",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({fields})});
  if(!r.ok)return sendJson(res,502,{error:"ثبت رأی انجام نشد",code:"firestore-"+r.status});
  const d=await pollResults(env,voterKey);
  return sendJson(res,200,{ok:true,...d});
}

async function toggleReaction(req,res,env){
  const body=await readBody(req);const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"برای امتیاز اول وارد حساب شو",code:"auth-invalid"});
  const itemKey=String(body.itemKey||"").trim().slice(0,200),action=String(body.action||"");
  if(!validItemKey(itemKey)||!["like","dislike"].includes(action))return sendJson(res,400,{error:"درخواست درست نیست",code:"item-invalid"});
  const tok=String(body.idToken),cur=await fsDoc("user_likes/"+encodeURIComponent(auth.uid),tok,"GET");
  let items=cur.ok?arrVals(cur.data,"items"):[],dislikes=cur.ok?arrVals(cur.data,"dislikeItems"):[];
  const wasLike=items.includes(itemKey),wasDis=dislikes.includes(itemKey);
  items=items.filter(x=>x!==itemKey);dislikes=dislikes.filter(x=>x!==itemKey);
  if(action==="like"&&!wasLike)items.push(itemKey);
  if(action==="dislike"&&!wasDis)dislikes.push(itemKey);
  const fields={items:{arrayValue:{values:items.map(v=>({stringValue:v}))}},dislikeItems:{arrayValue:{values:dislikes.map(v=>({stringValue:v}))}}};
  const w=await fsDoc("user_likes/"+encodeURIComponent(auth.uid),tok,"PATCH",fields,Object.keys(fields));
  if(!w.ok)return sendJson(res,502,{error:"ذخیره امتیاز انجام نشد",code:"firestore-"+w.status});
  const like=await fsDoc("likes/"+encodeURIComponent(itemKey),tok,"GET");
  const cnt=like.ok?Number((like.data.fields&&like.data.fields.count&&like.data.fields.count.integerValue)||0):0;
  const dcnt=like.ok?Number((like.data.fields&&like.data.fields.dislikeCount&&like.data.fields.dislikeCount.integerValue)||0):0;
  const nowLike=items.includes(itemKey),nowDis=dislikes.includes(itemKey);
  await fsDoc("likes/"+encodeURIComponent(itemKey),tok,"PATCH",{count:{integerValue:String(Math.max(0,cnt+(nowLike?1:0)-(wasLike?1:0)))},dislikeCount:{integerValue:String(Math.max(0,dcnt+(nowDis?1:0)-(wasDis?1:0)))}},["count","dislikeCount"]);
  return sendJson(res,200,await reactionState(env,itemKey,auth.uid));
}

async function fsAdminPatch(env, uid, fields) {
  const tok = await adminToken(env);
  const url = FS_BASE + "/users/" + encodeURIComponent(uid) + "?" +
    Object.keys(fields).map((k) => "updateMask.fieldPaths=" + k).join("&");
  const res = await fetch(url, { method: "PATCH",
    headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
    body: JSON.stringify({ fields }) });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, data };
}
async function saveSettings(req, res, env) {
  const body = await readBody(req, 300 * 1024);
  const auth = body.idToken && await verifyIdToken(env, String(body.idToken));
  if (!auth) return sendJson(res, 401, { error: "نشست ورود معتبر نیست؛ دوباره وارد شوید", code: "auth-invalid" });
  const st = body.settings || {};
  const fields = {};
  if (st.photo !== undefined) {
    const photo = String(st.photo || "");
    if (photo && !/^data:image\/(jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(photo)) {
      return sendJson(res, 400, { error: "فرمت تصویر درست نیست", code: "photo-invalid" });
    }
    if (photo.length > 220 * 1024) return sendJson(res, 400, { error: "حجم تصویر زیاد است", code: "photo-large" });
    fields.photo = { stringValue: photo };
  }
  if (st.notifUpdates !== undefined) fields.notifUpdates = { booleanValue: !!st.notifUpdates };
  if (st.twoFactor !== undefined) fields.twoFactor = { booleanValue: !!st.twoFactor };
  if (st.disabled !== undefined) fields.disabled = { booleanValue: !!st.disabled };
  if (!Object.keys(fields).length) return sendJson(res, 400, { error: "تنظیمی فرستاده نشد", code: "settings-empty" });
  fields.updatedAt = { timestampValue: new Date().toISOString() };
  const r = await fsAdminPatch(env, auth.uid, fields);
  if (!r.ok) return sendJson(res, 502, { error: "ذخیره تنظیمات انجام نشد", code: "firestore-" + r.status });
  return sendJson(res, 200, { ok: true, profile: profileFromDoc(r.data, auth.phone) });
}
async function changeEmail(req, res, env) {
  const body = await readBody(req);
  const auth = body.idToken && await verifyIdToken(env, String(body.idToken));
  if (!auth) return sendJson(res, 401, { error: "نشست ورود معتبر نیست؛ دوباره وارد شوید", code: "auth-invalid" });
  const email = String(body.email || "").trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 140) {
    return sendJson(res, 400, { error: "ایمیل درست نیست", code: "email-invalid" });
  }
  try {
    const tok = await adminToken(env);
    const r = await fetch("https://identitytoolkit.googleapis.com/v1/projects/gen-lang-client-0958476640/accounts:update",
      { method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
        body: JSON.stringify({ localId: auth.uid, email, emailVerified: true }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      const m = (d.error && d.error.message) || "";
      if (m.includes("EMAIL_EXISTS") || m.includes("already exists")) {
        return sendJson(res, 409, { error: "این ایمیل روی حساب دیگری ثبت شده است", code: "email-exists" });
      }
      console.error("change email failed", r.status, m);
      return sendJson(res, 502, { error: "تغییر ایمیل انجام نشد", code: "identity-" + r.status });
    }
  } catch (e) {
    return sendJson(res, 502, { error: "تغییر ایمیل انجام نشد", code: "identity-0" });
  }
  const r = await fsAdminPatch(env, auth.uid, {
    email: { stringValue: email },
    updatedAt: { timestampValue: new Date().toISOString() },
  });
  if (!r.ok) return sendJson(res, 502, { error: "ذخیره ایمیل انجام نشد", code: "firestore-" + r.status });
  return sendJson(res, 200, { ok: true, email, profile: profileFromDoc(r.data, auth.phone) });
}
async function profileDisabled(env, uid, idToken) {
  try {
    const r = await firestoreDoc(uid, idToken, "GET");
    if (!r.ok) return false;
    const p = profileFromDoc(r.data, "");
    return p.disabled || p.blocked;
  } catch { return false; }
}

// --- visitor counter + admin panel (Azade only) ---

// Dynamic admins: root admins above + promoted users in Firestore
// site_admins/{uid} {active:true}. Blocked users: users/{uid}.blocked.
// Tokens: users/{uid}.tokens (integer), every change logged in
// token_ledger. Tokens are not charged yet; future use: creating a
// game/chat room may cost tokens (admin grants = special offers).
const adminCache = new Map();
async function isAdminUid(env, uid) {
  if (!uid) return false;
  if (ADMIN_UIDS.includes(uid)) return true;
  const hit = adminCache.get(uid);
  if (hit && hit.exp > Date.now()) return hit.v;
  let v = false;
  try {
    const doc = await fsAdminGet(env, "site_admins/" + encodeURIComponent(uid));
    v = !!(doc.ok && doc.data && doc.data.fields && doc.data.fields.active && doc.data.fields.active.booleanValue);
  } catch (e) {}
  if (adminCache.size > 500) adminCache.clear();
  adminCache.set(uid, { v, exp: Date.now() + 60000 });
  return v;
}
const blockedCache = new Map();
async function userBlocked(env, uid) {
  if (!uid || ADMIN_UIDS.includes(uid)) return false;
  const hit = blockedCache.get(uid);
  if (hit && hit.exp > Date.now()) return hit.v;
  let v = false;
  try {
    const doc = await fsAdminGet(env, "users/" + encodeURIComponent(uid));
    if (doc.ok) { const p = profileFromDoc(doc.data, ""); v = p.blocked || p.disabled; }
  } catch (e) {}
  if (blockedCache.size > 500) blockedCache.clear();
  blockedCache.set(uid, { v, exp: Date.now() + 60000 });
  return v;
}
// Welcome gift: every account gets 20 tokens once (new and existing).
// Atomic + idempotent: deterministic ledger doc with exists:false
// precondition, so repeat logins/races never grant twice. Rooms stay free.
const WELCOME_TOKENS = 20;
async function grantWelcomeTokens(env, uid, doc) {
  if (!uid || !doc || !doc.fields) return false;
  const f = doc.fields;
  if (f.welcomeTokensGranted && f.welcomeTokensGranted.booleanValue) return false;
  if (f.mergedInto && f.mergedInto.stringValue) return false;
  const now = new Date().toISOString();
  const balance = Number((f.tokens && f.tokens.integerValue) || 0);
  const ledgerId = "welcome_" + String(uid).replace(/[^A-Za-z0-9_-]/g, "_");
  await fsCommit(env, [
    incWrite("users/" + uid, {
      welcomeTokensGranted: { booleanValue: true },
      welcomeTokensAt: { timestampValue: now },
      updatedAt: { timestampValue: now },
    }, { tokens: WELCOME_TOKENS }),
    { update: { name: FS_DOC_PREFIX + "/token_ledger/" + ledgerId, fields: {
        uid: { stringValue: uid }, delta: { integerValue: String(WELCOME_TOKENS) },
        balanceAfter: { integerValue: String(balance + WELCOME_TOKENS) },
        byUid: { stringValue: "system" },
        reason: { stringValue: "توکن خوش‌آمد" },
        createdAt: { timestampValue: now } } },
      currentDocument: { exists: false } },
  ]);
  return true;
}
async function recordLogin(env, uid, phone) {
  if (!uid) return;
  const now = new Date().toISOString();
  const cur = await fsAdminGet(env, "users/" + encodeURIComponent(uid));
  if (!cur.ok) return; // profile creation flow fills the doc later
  await grantWelcomeTokens(env, uid, cur.data).catch(() => {});
  const fields = { lastLoginAt: { timestampValue: now }, updatedAt: { timestampValue: now } };
  if (phone) { fields.mobileNumber = { stringValue: phone }; fields.phoneNumber = { stringValue: phone }; }
  await fsCommit(env, [incWrite("users/" + uid, fields, { loginCount: 1 })]);
}
function adminUserOut(doc, adminSet) {
  const uid = String(doc.name || "").split("/").pop();
  const p = profileFromDoc(doc, "");
  const phone = p.mobileNumber || (uid.startsWith("phone_98") ? "0" + uid.slice(8) : "");
  return { uid, displayName: p.displayName, username: p.username, email: p.email,
    loginEmail: p.loginEmail, phone, city: p.city, age: p.age,
    instagram: p.instagram, mafiaPage: p.mafiaPage,
    createdAt: p.createdAt, lastLoginAt: p.lastLoginAt, loginCount: p.loginCount,
    blocked: p.blocked, disabled: p.disabled, tokens: p.tokens,
    isAdmin: ADMIN_UIDS.includes(uid) || adminSet.has(uid),
    isRootAdmin: ADMIN_UIDS.includes(uid), mergedInto: p.mergedInto };
}
async function listAllUsers(env) {
  const tok = await adminToken(env);
  const docs = [];
  let pageToken = "";
  for (let i = 0; i < 10; i++) {
    const url = FS_BASE + "/users?pageSize=300" + (pageToken ? "&pageToken=" + encodeURIComponent(pageToken) : "");
    const r = await fetch(url, { headers: { Authorization: "Bearer " + tok } });
    if (r.status === 404) break;
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error("firestore-" + r.status);
    docs.push(...(d.documents || []));
    pageToken = d.nextPageToken || "";
    if (!pageToken) break;
  }
  const adminSet = new Set();
  const ar = await fetch(FS_BASE + "/site_admins?pageSize=300", { headers: { Authorization: "Bearer " + tok } });
  if (ar.ok) {
    const ad = await ar.json().catch(() => ({}));
    for (const doc of (ad.documents || [])) {
      if (doc.fields && doc.fields.active && doc.fields.active.booleanValue)
        adminSet.add(String(doc.name || "").split("/").pop());
    }
  }
  return docs.map(doc => adminUserOut(doc, adminSet))
    .sort((a, b) => String(b.lastLoginAt || b.createdAt).localeCompare(String(a.lastLoginAt || a.createdAt)));
}
async function adminUsers(req, res, env) {
  const ctx = await requireAdmin(req, res, env); if (!ctx) return;
  try {
    const q = String(ctx.body.q || "").trim().toLowerCase().slice(0, 80);
    let users = await listAllUsers(env);
    const total = users.length;
    if (q) users = users.filter(u => [u.displayName, u.username, u.email, u.phone, u.city, u.instagram, u.mafiaPage, u.uid]
      .join(" ").toLowerCase().includes(q));
    return sendJson(res, 200, { ok: true, total, users: users.slice(0, 500), me: ctx.auth.uid });
  } catch (e) { return sendJson(res, 502, { error: "خواندن کاربرها انجام نشد", code: String(e.message || "users") }); }
}
async function fsDeleteDoc(env, path) {
  const tok = await adminToken(env);
  const r = await fetch(FS_BASE + "/" + path, { method: "DELETE", headers: { Authorization: "Bearer " + tok } });
  return r.ok || r.status === 404;
}
async function adminUserAction(req, res, env) {
  const ctx = await requireAdmin(req, res, env); if (!ctx) return;
  const action = String(ctx.body.action || "");
  const uid = String(ctx.body.uid || "").trim();
  if (!uid || uid.length > 128 || /[\/]/.test(uid))
    return sendJson(res, 400, { error: "شناسه کاربر درست نیست", code: "user-id" });
  const isRoot = ADMIN_UIDS.includes(uid);
  const now = new Date().toISOString();
  try {
    if (action === "block" || action === "unblock") {
      if (uid === ctx.auth.uid) return sendJson(res, 400, { error: "خودت را نمی‌توانی بلاک کنی", code: "user-self" });
      if (isRoot) return sendJson(res, 400, { error: "مدیر اصلی سایت را نمی‌شود بلاک کرد", code: "user-root" });
      const w = await fsAdminPatchPath(env, "users/" + encodeURIComponent(uid), {
        blocked: { booleanValue: action === "block" },
        blockedAt: { timestampValue: now }, blockedBy: { stringValue: ctx.auth.uid },
        blockReason: { stringValue: String(ctx.body.reason || "").trim().slice(0, 300) },
        updatedAt: { timestampValue: now } });
      if (!w.ok) throw new Error("firestore-" + w.status);
      blockedCache.delete(uid);
      return sendJson(res, 200, { ok: true, action, uid, blocked: action === "block" });
    }
    if (action === "promote" || action === "demote") {
      if (uid === ctx.auth.uid && action === "demote")
        return sendJson(res, 400, { error: "مدیر بودن خودت را نمی‌توانی برداری", code: "user-self" });
      if (isRoot) return sendJson(res, 400, { error: "مدیر اصلی سایت همیشه مدیر است", code: "user-root" });
      const w = await fsAdminPatchPath(env, "site_admins/" + encodeURIComponent(uid), {
        active: { booleanValue: action === "promote" },
        updatedAt: { timestampValue: now }, byUid: { stringValue: ctx.auth.uid } });
      if (!w.ok) throw new Error("firestore-" + w.status);
      adminCache.delete(uid);
      return sendJson(res, 200, { ok: true, action, uid, isAdmin: action === "promote" });
    }
    if (action === "token") {
      const amount = Math.trunc(Number(ctx.body.amount));
      if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 100000)
        return sendJson(res, 400, { error: "تعداد توکن درست نیست", code: "token-amount" });
      const cur = await fsAdminGet(env, "users/" + encodeURIComponent(uid));
      if (!cur.ok) return sendJson(res, 404, { error: "این کاربر پیدا نشد", code: "user-not-found" });
      const balance = Math.max(0, profileFromDoc(cur.data, "").tokens);
      if (balance + amount < 0)
        return sendJson(res, 400, { error: "موجودی توکن کاربر کمتر از این مقدار است (موجودی: " + balance + ")", code: "token-balance" });
      const ledgerId = "tk-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      await fsCommit(env, [
        incWrite("users/" + uid, { updatedAt: { timestampValue: now } }, { tokens: amount }),
        { update: { name: FS_DOC_PREFIX + "/token_ledger/" + ledgerId, fields: {
          uid: { stringValue: uid }, delta: { integerValue: String(amount) },
          balanceAfter: { integerValue: String(balance + amount) },
          byUid: { stringValue: ctx.auth.uid },
          reason: { stringValue: String(ctx.body.reason || "آفر ویژه مدیر").trim().slice(0, 300) },
          createdAt: { timestampValue: now } } } },
      ]);
      return sendJson(res, 200, { ok: true, action, uid, tokens: balance + amount });
    }
    if (action === "delete") {
      if (uid === ctx.auth.uid) return sendJson(res, 400, { error: "حساب خودت را از اینجا حذف نکن", code: "user-self" });
      if (isRoot) return sendJson(res, 400, { error: "مدیر اصلی سایت را نمی‌شود حذف کرد", code: "user-root" });
      // Auth account first, then profile/favorites/admin flag.
      let authDeleted = false;
      try {
        const tok = await adminToken(env);
        const r = await fetch("https://identitytoolkit.googleapis.com/v1/projects/gen-lang-client-0958476640/accounts:delete", {
          method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
          body: JSON.stringify({ localId: uid }) });
        authDeleted = r.ok;
        if (!r.ok) console.error("auth delete failed", r.status);
      } catch (e) { console.error("auth delete failed", e.message); }
      await fsDeleteDoc(env, "users/" + encodeURIComponent(uid));
      await fsDeleteDoc(env, "user_likes/" + encodeURIComponent(uid));
      await fsDeleteDoc(env, "site_admins/" + encodeURIComponent(uid));
      adminCache.delete(uid); blockedCache.delete(uid);
      return sendJson(res, 200, { ok: true, action, uid, authDeleted });
    }
    return sendJson(res, 400, { error: "عمل مدیریت کاربر درست نیست", code: "user-action" });
  } catch (e) { return sendJson(res, 502, { error: "مدیریت کاربر انجام نشد", code: String(e.message || "users") }); }
}

const ADMIN_UIDS=["PZUPpQ23Kyf1dzHkUBV69gfmxh03","WivVNQgGsnNPb9axodOViC1RYdg1","phone_989127272805"];
const FS_DOC_PREFIX=FS_BASE.replace("https://firestore.googleapis.com/v1/","");
const tehranDay=()=>new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());
const intField=(doc,k)=>Number(((doc&&doc.fields&&doc.fields[k]&&doc.fields[k].integerValue)||0));
async function fsCommit(env,writes){
  const tok=await adminToken(env);
  const r=await fetch(FS_BASE+":commit",{method:"POST",headers:{Authorization:"Bearer "+tok,"Content-Type":"application/json"},body:JSON.stringify({writes})});
  if(!r.ok)throw new Error("firestore-"+r.status);
  return r.json().catch(()=>({}));
}
const incWrite=(path,fields,incs)=>({update:{name:FS_DOC_PREFIX+"/"+path,fields},updateMask:{fieldPaths:Object.keys(fields)},updateTransforms:Object.entries(incs).map(([fieldPath,v])=>({fieldPath,increment:{integerValue:String(v)}}))});
async function recordVisit(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const visitorId=String(body.visitorId||"").trim();
  if(!/^v[a-z0-9]{10,40}$/.test(visitorId))return sendJson(res,400,{error:"شناسه بازدیدکننده درست نیست",code:"visitor-invalid"});
  const day=tehranDay(),hash=crypto.createHash("sha256").update(visitorId).digest("hex").slice(0,40);
  const now=new Date().toISOString();
  try{
    if(body.count===false){
      const [counter,today]=await Promise.all([fsAdminGet(env,"site_stats/counter"),fsAdminGet(env,"site_stats/day-"+day)]);
      return sendJson(res,200,{ok:true,total:intField(counter.data,"total"),unique:intField(counter.data,"unique"),
        today:intField(today.data,"total"),todayUnique:intField(today.data,"unique"),date:day});
    }
    const [vSeen,dSeen]=await Promise.all([
      fsAdminGet(env,"site_visitors/"+hash),
      fsAdminGet(env,"site_visitor_days/"+day+"_"+hash)]);
    const isNew=!vSeen.ok,isNewToday=!dSeen.ok;
    const writes=[
      incWrite("site_stats/counter",{updatedAt:{timestampValue:now}},{total:1,unique:isNew?1:0}),
      incWrite("site_stats/day-"+day,{date:{stringValue:day},updatedAt:{timestampValue:now}},{total:1,unique:isNewToday?1:0}),
      incWrite("site_visitors/"+hash,{lastSeen:{timestampValue:now},...(isNew?{firstSeen:{timestampValue:now}}:{})},{visits:1}),
    ];
    if(isNewToday)writes.push(incWrite("site_visitor_days/"+day+"_"+hash,{date:{stringValue:day},firstSeen:{timestampValue:now}},{visits:1}));
    await fsCommit(env,writes);
    const [counter,today]=await Promise.all([fsAdminGet(env,"site_stats/counter"),fsAdminGet(env,"site_stats/day-"+day)]);
    return sendJson(res,200,{ok:true,total:intField(counter.data,"total"),unique:intField(counter.data,"unique"),
      today:intField(today.data,"total"),todayUnique:intField(today.data,"unique"),date:day});
  }catch(e){return sendJson(res,502,{error:"شمارنده بازدید انجام نشد",code:String(e.message||"visits")});}
}
async function countCollection(env,coll,sumFields){
  const tok=await adminToken(env);let count=0;const sums={};(sumFields||[]).forEach(f=>sums[f]=0);
  let pageToken="";
  for(let i=0;i<20;i++){
    const url=FS_BASE+"/"+coll+"?pageSize=300"+(pageToken?"&pageToken="+encodeURIComponent(pageToken):"");
    const r=await fetch(url,{headers:{Authorization:"Bearer "+tok}});
    if(r.status===404)break;
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error("firestore-"+r.status);
    for(const doc of (d.documents||[])){count++;for(const f of (sumFields||[]))sums[f]+=intField(doc,f);}
    pageToken=d.nextPageToken||"";if(!pageToken)break;
  }
  return {count,sums};
}
async function adminStats(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth)return sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});
  if(!(await isAdminUid(env,auth.uid)))return sendJson(res,403,{error:"این بخش فقط برای مدیر سایت است",code:"admin-only"});
  try{
    const day=tehranDay();
    const [counter,today,users,stars,polls,likes,statsDocs]=await Promise.all([
      fsAdminGet(env,"site_stats/counter"),fsAdminGet(env,"site_stats/day-"+day),
      countCollection(env,"users"),countCollection(env,"cafe_votes",["stars"]),
      countCollection(env,"poll_votes"),countCollection(env,"likes",["count","dislikeCount"]),
      countCollection(env,"site_stats",["total","unique"])]);
    // last 7 day docs
    const days=[];
    for(let i=0;i<7;i++){
      const d=new Date(Date.now()-i*86400000);
      const key=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).format(d);
      const doc=await fsAdminGet(env,"site_stats/day-"+key);
      days.push({date:key,total:doc.ok?intField(doc.data,"total"):0,unique:doc.ok?intField(doc.data,"unique"):0});
    }
    return sendJson(res,200,{ok:true,date:day,
      visits:{total:intField(counter.data,"total"),unique:intField(counter.data,"unique"),
        today:intField(today.data,"total"),todayUnique:intField(today.data,"unique"),days},
      users:users.count,
      stars:{votes:stars.count,average:stars.count?Math.round(stars.sums.stars/stars.count*100)/100:0},
      polls:polls.count,
      reactions:{items:likes.count,likes:likes.sums.count,dislikes:likes.sums.dislikeCount}});
  }catch(e){return sendJson(res,502,{error:"خواندن آمار ادمین انجام نشد",code:String(e.message||"admin")});}
}

// --- admin broadcast messages to all users ---
const strField=(doc,k)=>String(((doc&&doc.fields&&doc.fields[k]&&doc.fields[k].stringValue)||""));
const boolField=(doc,k)=>!!(doc&&doc.fields&&doc.fields[k]&&doc.fields[k].booleanValue);
async function requireAdmin(req,res,env){
  const body=await readBody(req);
  const auth=body.idToken&&await verifyIdToken(env,String(body.idToken));
  if(!auth){sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});return null}
  if(!(await isAdminUid(env,auth.uid))){sendJson(res,403,{error:"این بخش فقط برای مدیر سایت است",code:"admin-only"});return null}
  return {body,auth};
}
async function listBroadcasts(env){
  const tok=await adminToken(env);
  const r=await fetch(FS_BASE+"/admin_broadcasts?pageSize=100",{headers:{Authorization:"Bearer "+tok}});
  if(r.status===404)return [];
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error("firestore-"+r.status);
  return (d.documents||[]).map(doc=>({id:String(doc.name||"").split("/").pop(),
    title:strField(doc,"title"),text:strField(doc,"text"),
    createdAt:String(((doc.fields&&doc.fields.createdAt&&(doc.fields.createdAt.timestampValue||doc.fields.createdAt.stringValue))||"")),active:boolField(doc,"active")}))
    .sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt)));
}
async function publicBroadcasts(req,res,env){
  try{const all=await listBroadcasts(env);
    return sendJson(res,200,{ok:true,messages:all.filter(m=>m.active).slice(0,20)});
  }catch(e){return sendJson(res,502,{error:"خواندن پیام‌های مدیر انجام نشد",code:String(e.message||"broadcast")})}
}
async function adminBroadcasts(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  try{return sendJson(res,200,{ok:true,messages:await listBroadcasts(env)})}
  catch(e){return sendJson(res,502,{error:"خواندن پیام‌ها انجام نشد",code:String(e.message||"broadcast")})}
}
async function adminBroadcastSend(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const title=String(ctx.body.title||"").trim().slice(0,120);
  const text=String(ctx.body.text||"").trim().slice(0,1000);
  if(!title||!text)return sendJson(res,400,{error:"عنوان و متن پیام را بنویس",code:"broadcast-empty"});
  const id="bc-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const now=new Date().toISOString();
  const w=await fsAdminPatchPath(env,"admin_broadcasts/"+id,{
    title:{stringValue:title},text:{stringValue:text},
    createdAt:{timestampValue:now},authorUid:{stringValue:ctx.auth.uid},
    active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"ارسال پیام انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true,message:{id,title,text,createdAt:now,active:true}});
}
async function adminBroadcastDelete(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const id=String(ctx.body.id||"").trim();
  if(!/^bc-[a-z0-9-]{4,40}$/.test(id))return sendJson(res,400,{error:"شناسه پیام درست نیست",code:"broadcast-id"});
  const w=await fsAdminPatchPath(env,"admin_broadcasts/"+encodeURIComponent(id),{active:{booleanValue:false}});
  if(!w.ok)return sendJson(res,502,{error:"حذف پیام انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true});
}


// --- suggested pages of the site: admin picks, public view ---
async function listSuggested(env){
  const tok=await adminToken(env);
  const r=await fetch(FS_BASE+"/admin_suggested_pages?pageSize=100",{headers:{Authorization:"Bearer "+tok}});
  if(r.status===404)return [];
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error("firestore-"+r.status);
  return (d.documents||[]).map(doc=>({handle:strField(doc,"handle"),
    createdAt:String(((doc.fields&&doc.fields.createdAt&&(doc.fields.createdAt.timestampValue||doc.fields.createdAt.stringValue))||"")),
    active:boolField(doc,"active")})).filter(x=>x.handle)
    .sort((a,b)=>String(a.createdAt).localeCompare(String(b.createdAt)));
}
async function publicSuggested(req,res,env){
  try{const all=await listSuggested(env);
    return sendJson(res,200,{ok:true,handles:all.filter(x=>x.active).map(x=>x.handle)});
  }catch(e){return sendJson(res,502,{error:"خواندن پیج‌های پیشنهادی سایت انجام نشد",code:String(e.message||"suggested")})}
}
async function adminSuggested(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  try{return sendJson(res,200,{ok:true,pages:await listSuggested(env)})}
  catch(e){return sendJson(res,502,{error:"خواندن پیج‌های پیشنهادی انجام نشد",code:String(e.message||"suggested")})}
}
const handleOk=h=>/^[a-z0-9._]{1,40}$/.test(h);
async function adminSuggestedAdd(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const handle=String(ctx.body.handle||"").trim().replace(/^@/,"").toLowerCase();
  if(!handleOk(handle))return sendJson(res,400,{error:"هندل پیج درست نیست",code:"suggested-handle"});
  const w=await fsAdminPatchPath(env,"admin_suggested_pages/"+encodeURIComponent(handle),{
    handle:{stringValue:handle},createdAt:{timestampValue:new Date().toISOString()},
    authorUid:{stringValue:ctx.auth.uid},active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"افزودن پیج پیشنهادی انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true,handle});
}
async function adminSuggestedDelete(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const handle=String(ctx.body.handle||"").trim().replace(/^@/,"").toLowerCase();
  if(!handleOk(handle))return sendJson(res,400,{error:"هندل پیج درست نیست",code:"suggested-handle"});
  const w=await fsAdminPatchPath(env,"admin_suggested_pages/"+encodeURIComponent(handle),{active:{booleanValue:false}});
  if(!w.ok)return sendJson(res,502,{error:"حذف پیج پیشنهادی انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true});
}

// --- attractive scenes gallery: public view, admin-only add/delete ---
const SCENE_CATS=["فیلم کوتاه","عکس جذاب","لحظه خنده‌دار","دفاعیه و رأی‌گیری","شب مافیا","پشت صحنه"];
const sceneUrlOk=u=>/^https:\/\/[^\s"'<>]{4,600}$/.test(u)||/^assets\/scenes\/[A-Za-z0-9._-]{1,120}$/.test(u);
async function listScenes(env){
  const tok=await adminToken(env);
  const r=await fetch(FS_BASE+"/site_scenes?pageSize=200",{headers:{Authorization:"Bearer "+tok}});
  if(r.status===404)return [];
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error("firestore-"+r.status);
  return (d.documents||[]).map(doc=>({id:String(doc.name||"").split("/").pop(),
    title:strField(doc,"title"),caption:strField(doc,"caption"),url:strField(doc,"url"),
    poster:strField(doc,"poster"),type:strField(doc,"type")==="photo"?"photo":"video",
    category:strField(doc,"category"),
    createdAt:String(((doc.fields&&doc.fields.createdAt&&(doc.fields.createdAt.timestampValue||doc.fields.createdAt.stringValue))||"")),
    active:boolField(doc,"active"),shareUrl:"https://mafiayab.onrender.com/#scene/"+String(doc.name||"").split("/").pop()}))
    .sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt)));
}
// --- scene heart likes: guest device or signed-in account, server-persisted ---
const sceneIdOk=id=>/^[A-Za-z0-9_-]{1,80}$/.test(id);
async function sceneLikeState(env,ids,actor){
  const out={};
  await Promise.all(ids.map(async id=>{
    const [counter,mine]=await Promise.all([
      fsAdminGet(env,"likes/"+encodeURIComponent("scene_"+id)),
      actor?fsAdminGet(env,"scene_likes/"+encodeURIComponent(id+"__"+actor.replace(/[^A-Za-z0-9_-]/g,"_"))):Promise.resolve(null)]);
    out[id]={count:Math.max(0,intField(counter&&counter.data,"count")),liked:!!(mine&&mine.ok)};
  }));
  return out;
}
async function sceneLikes(req,res,env){
  const body=await readBody(req,64*1024);
  const ids=[...new Set((Array.isArray(body.ids)?body.ids:[]).map(x=>String(x||"").trim()).filter(sceneIdOk))].slice(0,200);
  const actor=await pollIdentity(env,body);
  try{return sendJson(res,200,{ok:true,likes:await sceneLikeState(env,ids,actor)})}
  catch(e){return sendJson(res,502,{error:"خواندن لایک‌ها انجام نشد",code:String(e.message||"scene-likes")})}
}
async function sceneLikeToggle(req,res,env){
  const body=await readBody(req,64*1024);
  const id=String(body.id||"").trim();
  if(!sceneIdOk(id))return sendJson(res,400,{error:"شناسه صحنه درست نیست",code:"scene-id"});
  const actor=await pollIdentity(env,body);
  if(!actor)return sendJson(res,400,{error:"شناسه دستگاه پیدا نشد؛ صفحه را رفرش کن",code:"scene-actor"});
  if(!bumpCounter("scene-like-"+actor,240))return sendJson(res,429,{error:"لایک‌هایت در این ساعت زیاد شده است؛ کمی صبر کن",code:"scene-like-rate"});
  if(id.startsWith("sc-")){
    const scene=await fsAdminGet(env,"site_scenes/"+encodeURIComponent(id));
    if(!scene.ok||!boolField(scene.data,"active"))return sendJson(res,404,{error:"این صحنه پیدا نشد",code:"scene-not-found"});
  }
  const likeId=id+"__"+actor.replace(/[^A-Za-z0-9_-]/g,"_");
  const existing=await fsAdminGet(env,"scene_likes/"+encodeURIComponent(likeId));
  const counter=await fsAdminGet(env,"likes/"+encodeURIComponent("scene_"+id));
  const cur=Math.max(0,intField(counter&&counter.data,"count"));
  const now=new Date().toISOString();
  try{
    if(existing.ok){
      await fsCommit(env,[
        {delete:FS_DOC_PREFIX+"/scene_likes/"+likeId},
        incWrite("likes/scene_"+id,{updatedAt:{timestampValue:now}},{count:-1})]);
      return sendJson(res,200,{ok:true,id,liked:false,count:Math.max(0,cur-1)});
    }
    await fsCommit(env,[
      {update:{name:FS_DOC_PREFIX+"/scene_likes/"+likeId,fields:{
        sceneId:{stringValue:id},actor:{stringValue:actor},createdAt:{timestampValue:now}}}},
      incWrite("likes/scene_"+id,{updatedAt:{timestampValue:now}},{count:1})]);
    return sendJson(res,200,{ok:true,id,liked:true,count:cur+1});
  }catch(e){return sendJson(res,502,{error:"ثبت لایک انجام نشد",code:String(e.message||"scene-like")})}
}
async function publicScenes(req,res,env){
  try{const all=await listScenes(env);
    return sendJson(res,200,{ok:true,items:all.filter(x=>x.active).slice(0,200)});
  }catch(e){return sendJson(res,502,{error:"خواندن صحنه‌ها انجام نشد",code:String(e.message||"scenes")})}
}
async function adminScenes(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  try{return sendJson(res,200,{ok:true,items:await listScenes(env)})}
  catch(e){return sendJson(res,502,{error:"خواندن صحنه‌ها انجام نشد",code:String(e.message||"scenes")})}
}
async function adminSceneAdd(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const title=String(ctx.body.title||"").trim().slice(0,120);
  const caption=String(ctx.body.caption||"").trim().slice(0,500);
  const url=String(ctx.body.url||"").trim().slice(0,600);
  const poster=String(ctx.body.poster||"").trim().slice(0,600);
  const type=ctx.body.type==="photo"?"photo":"video";
  const category=SCENE_CATS.includes(ctx.body.category)?ctx.body.category:SCENE_CATS[0];
  if(!title||!url)return sendJson(res,400,{error:"عنوان و لینک فیلم یا عکس را بنویس",code:"scene-empty"});
  if(!sceneUrlOk(url)||(poster&&!sceneUrlOk(poster)))
    return sendJson(res,400,{error:"لینک درست نیست؛ لینک مستقیم https فیلم یا عکس را بگذار",code:"scene-url"});
  const id="sc-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const now=new Date().toISOString();
  const w=await fsAdminPatchPath(env,"site_scenes/"+id,{
    title:{stringValue:title},caption:{stringValue:caption},url:{stringValue:url},
    poster:{stringValue:poster},type:{stringValue:type},category:{stringValue:category},
    createdAt:{timestampValue:now},authorUid:{stringValue:ctx.auth.uid},
    active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"افزودن صحنه انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true,item:{id,title,caption,url,poster,type,category,createdAt:now,active:true}});
}
async function adminSceneDelete(req,res,env){
  const ctx=await requireAdmin(req,res,env);if(!ctx)return;
  const id=String(ctx.body.id||"").trim();
  if(!/^sc-[a-z0-9-]{4,40}$/.test(id))return sendJson(res,400,{error:"شناسه صحنه درست نیست",code:"scene-id"});
  const w=await fsAdminPatchPath(env,"site_scenes/"+encodeURIComponent(id),{active:{booleanValue:false}});
  if(!w.ok)return sendJson(res,502,{error:"حذف صحنه انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true});
}


// --- scene file upload from phone gallery (admin only) ---
// Firebase Storage bucket does not exist for this project (checked
// 2026-12-30: both .firebasestorage.app and .appspot.com 404), so files
// are stored compressed/chunked in Firestore and streamed back here.
const SCENE_MEDIA_TYPES={"image/jpeg":"photo","image/png":"photo","image/webp":"photo","image/gif":"photo","video/mp4":"video","video/webm":"video","video/quicktime":"video"};
function readRaw(req,maxBytes){
  return new Promise((resolve,reject)=>{
    let size=0;const chunks=[];let over=false;
    req.on("data",c=>{size+=c.length;if(size>maxBytes){over=true;chunks.length=0;return}if(!over)chunks.push(c)});
    req.on("end",()=>over?reject(new Error("too-large")):resolve(Buffer.concat(chunks)));
    req.on("error",reject);
  });
}
const hdr=(req,k)=>{try{return decodeURIComponent(String(req.headers[k]||""))}catch{return ""}};
async function adminSceneUpload(req,res,env){
  const token=String(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
  const auth=token&&await verifyIdToken(env,token);
  if(!auth)return sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});
  if(!(await isAdminUid(env,auth.uid)))return sendJson(res,403,{error:"این بخش فقط برای مدیر سایت است",code:"admin-only"});
  const contentType=String(req.headers["content-type"]||"").split(";")[0].trim().toLowerCase();
  const type=SCENE_MEDIA_TYPES[contentType];
  if(!type)return sendJson(res,400,{error:"این نوع فایل قبول نیست؛ عکس jpg/png/webp یا فیلم mp4/webm بفرست",code:"scene-file-type"});
  const title=hdr(req,"x-scene-title").trim().slice(0,120);
  const caption=hdr(req,"x-scene-caption").trim().slice(0,500);
  const category=SCENE_CATS.includes(hdr(req,"x-scene-category"))?hdr(req,"x-scene-category"):(type==="photo"?"عکس جذاب":"فیلم کوتاه");
  if(!title)return sendJson(res,400,{error:"عنوان صحنه را بنویس",code:"scene-empty"});
  const max=type==="photo"?3*1024*1024:20*1024*1024;
  let buf;
  try{buf=await readRaw(req,max)}catch(e){
    return sendJson(res,413,{error:type==="photo"?"عکس بعد از فشرده‌سازی هم بزرگ است؛ عکس کوچک‌تری انتخاب کن (حداکثر ۳ مگابایت)":"فیلم بزرگ‌تر از ۲۰ مگابایت است؛ فیلم کوتاه‌تر یا کم‌حجم‌تری انتخاب کن",code:"scene-too-large"});
  }
  if(!buf.length)return sendJson(res,400,{error:"فایلی انتخاب نشده است",code:"scene-no-file"});
  const id="sc-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const now=new Date().toISOString();
  const CHUNK=450*1024, parts=[];
  for(let i=0;i<buf.length;i+=CHUNK)parts.push(buf.subarray(i,i+CHUNK));
  try{
    for(let b=0;b<parts.length;b+=8){
      const writes=parts.slice(b,b+8).map((part,j)=>({update:{
        name:FS_DOC_PREFIX+"/site_scene_media/"+id+"/chunks/"+String(b+j).padStart(4,"0"),
        fields:{data:{stringValue:part.toString("base64")}}}}));
      await fsCommit(env,writes);
    }
  }catch(e){return sendJson(res,502,{error:"آپلود فایل انجام نشد؛ دوباره تلاش کن",code:String(e.message||"upload")})}
  const url="https://mafiayab-phone-auth.onrender.com/scene-media/"+id;
  const w=await fsAdminPatchPath(env,"site_scenes/"+id,{
    title:{stringValue:title},caption:{stringValue:caption},url:{stringValue:url},
    poster:{stringValue:""},type:{stringValue:type},category:{stringValue:category},
    contentType:{stringValue:contentType},size:{integerValue:String(buf.length)},
    chunks:{integerValue:String(parts.length)},
    createdAt:{timestampValue:now},authorUid:{stringValue:auth.uid},
    active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"افزودن صحنه انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true,item:{id,title,caption,url,poster:"",type,category,createdAt:now,active:true,size:buf.length},
    shareUrl:"https://mafiayab.onrender.com/#scene/"+id});
}
async function sceneMedia(req,res,env,id){
  try{
    const doc=await fsAdminGet(env,"site_scenes/"+encodeURIComponent(id));
    if(!doc.ok||!boolField(doc.data,"active"))return sendJson(res,404,{error:"صحنه پیدا نشد"});
    const tok=await adminToken(env);
    const r=await fetch(FS_BASE+"/site_scene_media/"+encodeURIComponent(id)+"/chunks?pageSize=100",
      {headers:{Authorization:"Bearer "+tok}});
    const d=await r.json().catch(()=>({}));
    if(!r.ok||!(d.documents||[]).length)return sendJson(res,404,{error:"فایل صحنه پیدا نشد"});
    const docs=(d.documents||[]).sort((a,b)=>String(a.name).localeCompare(String(b.name)));
    const buf=Buffer.concat(docs.map(x=>Buffer.from(strField(x,"data"),"base64")));
    const ct=strField(doc.data,"contentType")||"application/octet-stream";
    const range=String(req.headers.range||"").match(/^bytes=(\d*)-(\d*)$/);
    const headers={"Content-Type":ct,"Accept-Ranges":"bytes",
      "Cache-Control":"public, max-age=86400",...corsHeaders(req)};
    if(range&&(range[1]||range[2])){
      let start=range[1]?Number(range[1]):0;
      let end=range[2]?Number(range[2]):buf.length-1;
      if(!range[1]){start=Math.max(0,buf.length-Number(range[2]));end=buf.length-1}
      end=Math.min(end,buf.length-1);
      if(start>end||start>=buf.length){res.writeHead(416,{...headers,"Content-Range":"bytes */"+buf.length});return res.end()}
      const part=buf.subarray(start,end+1);
      res.writeHead(206,{...headers,"Content-Length":part.length,
        "Content-Range":"bytes "+start+"-"+end+"/"+buf.length});
      return res.end(part);
    }
    res.writeHead(200,{...headers,"Content-Length":buf.length});
    return res.end(buf);
  }catch(e){return sendJson(res,502,{error:"خواندن فایل صحنه انجام نشد"})}
}


// --- forum: users talk and exchange opinions (like Mafia Universe forums) ---
// Guests read; signed-in users post/reply/like/report; admins pin/lock/
// delete/ban. Data in Firestore: forum_threads (+replies subcollection),
// forum_likes, forum_reports, forum_banned.
const FORUM_CATS=["عمومی","سناریوها","نقش‌ها","گردانندگی","کافه‌ها"];
const forumIdOk=id=>/^ft-[a-z0-9-]{4,40}$/.test(id);
const replyIdOk=id=>/^fr-[a-z0-9-]{4,40}$/.test(id);
const tsField=(doc,k)=>String(((doc&&doc.fields&&doc.fields[k]&&(doc.fields[k].timestampValue||doc.fields[k].stringValue))||""));
function forumThreadOut(doc,me){
  const id=String(doc.name||"").split("/").pop();
  return {id,title:strField(doc,"title"),body:strField(doc,"body"),
    category:strField(doc,"category"),authorName:strField(doc,"authorName")||"کاربر مافیایاب",
    authorUid:strField(doc,"authorUid"),
    createdAt:tsField(doc,"createdAt"),lastReplyAt:tsField(doc,"lastReplyAt")||tsField(doc,"createdAt"),
    replyCount:intField(doc,"replyCount"),likeCount:intField(doc,"likeCount"),
    pinned:boolField(doc,"pinned"),locked:boolField(doc,"locked"),
    mine:!!(me&&me.uid===strField(doc,"authorUid")),
    shareUrl:"https://mafiayab.onrender.com/#forum/"+id};
}
function forumReplyOut(doc,me){
  return {id:String(doc.name||"").split("/").pop(),body:strField(doc,"body"),
    authorName:strField(doc,"authorName")||"کاربر مافیایاب",authorUid:strField(doc,"authorUid"),
    createdAt:tsField(doc,"createdAt"),likeCount:intField(doc,"likeCount"),
    mine:!!(me&&me.uid===strField(doc,"authorUid"))};
}
async function forumMe(env,body){
  if(!body||!body.idToken)return null;
  const auth=await verifyIdToken(env,String(body.idToken));
  if(!auth)return null;
  return {uid:auth.uid,isAdmin:await isAdminUid(env,auth.uid)};
}
async function forumAuthorName(env,uid){
  try{
    const doc=await fsAdminGet(env,"users/"+encodeURIComponent(uid));
    if(doc.ok){const p=profileFromDoc(doc.data,"");
      const name=(p.displayName||p.username||"").trim();
      if(name)return name.slice(0,60);}
  }catch(e){}
  return "کاربر مافیایاب";
}
async function forumCanPost(env,me){
  if(!me)return {error:"برای نوشتن در فروم اول وارد حساب شو",code:"login-required",status:401};
  if(await userBlocked(env,me.uid))
    return {error:"حساب تو توسط مدیر سایت بسته شده است",code:"account-blocked",status:403};
  const banned=await fsAdminGet(env,"forum_banned/"+encodeURIComponent(me.uid));
  if(banned.ok&&boolField(banned.data,"active"))
    return {error:"دسترسی نوشتن تو در فروم توسط مدیر بسته شده است",code:"forum-banned",status:403};
  return null;
}
const forumTextOk=(t,min,max)=>{
  if(t.length<min)return "متن خیلی کوتاه است";
  if(t.length>max)return "متن خیلی بلند است (حداکثر "+max+" حرف)";
  if((t.match(/https?:\/\//gi)||[]).length>3)return "لینک زیاد در یک پیام مجاز نیست";
  return "";
};
async function listForumThreads(env){
  const tok=await adminToken(env);
  const r=await fetch(FS_BASE+"/forum_threads?pageSize=300",{headers:{Authorization:"Bearer "+tok}});
  if(r.status===404)return [];
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error("firestore-"+r.status);
  return (d.documents||[]).filter(doc=>boolField(doc,"active"));
}
async function forumThreads(req,res,env){
  const body=await readBody(req,64*1024);
  try{
    const me=await forumMe(env,body);
    const cat=FORUM_CATS.includes(body.category)?body.category:"";
    const q=String(body.q||"").trim().toLowerCase().slice(0,80);
    let all=(await listForumThreads(env)).map(doc=>forumThreadOut(doc,me));
    const counts={};FORUM_CATS.forEach(c=>counts[c]=0);
    all.forEach(t=>{if(counts[t.category]!=null)counts[t.category]++});
    if(cat)all=all.filter(t=>t.category===cat);
    if(q)all=all.filter(t=>(t.title+" "+t.body+" "+t.authorName).toLowerCase().includes(q));
    all.sort((a,b)=>(b.pinned-a.pinned)||String(b.lastReplyAt).localeCompare(String(a.lastReplyAt)));
    let liked=[];
    if(me){
      const tok=await adminToken(env);
      const r=await fetch(FS_BASE+"/forum_likes?pageSize=300",{headers:{Authorization:"Bearer "+tok}});
      const d=await r.json().catch(()=>({}));
      liked=(d.documents||[]).filter(doc=>strField(doc,"uid")===me.uid)
        .map(doc=>strField(doc,"replyId")?strField(doc,"threadId")+"/"+strField(doc,"replyId"):strField(doc,"threadId"));
    }
    return sendJson(res,200,{ok:true,categories:FORUM_CATS,counts,threads:all.slice(0,200),
      me:me?{uid:me.uid,isAdmin:me.isAdmin}:null,liked});
  }catch(e){return sendJson(res,502,{error:"خواندن فروم انجام نشد",code:String(e.message||"forum")})}
}
async function forumThread(req,res,env){
  const body=await readBody(req,64*1024);
  const id=String(body.id||"").trim();
  if(!forumIdOk(id))return sendJson(res,400,{error:"شناسه موضوع درست نیست",code:"forum-id"});
  try{
    const me=await forumMe(env,body);
    const doc=await fsAdminGet(env,"forum_threads/"+encodeURIComponent(id));
    if(!doc.ok||!boolField(doc.data,"active"))return sendJson(res,404,{error:"این موضوع پیدا نشد",code:"forum-not-found"});
    const tok=await adminToken(env);
    const r=await fetch(FS_BASE+"/forum_threads/"+encodeURIComponent(id)+"/replies?pageSize=300",
      {headers:{Authorization:"Bearer "+tok}});
    const d=r.status===404?{}:await r.json().catch(()=>({}));
    if(r.status!==404&&!r.ok)throw new Error("firestore-"+r.status);
    const replies=(d.documents||[]).filter(x=>boolField(x,"active"))
      .map(x=>forumReplyOut(x,me))
      .sort((a,b)=>String(a.createdAt).localeCompare(String(b.createdAt)));
    return sendJson(res,200,{ok:true,thread:forumThreadOut(doc.data,me),replies,
      me:me?{uid:me.uid,isAdmin:me.isAdmin}:null});
  }catch(e){return sendJson(res,502,{error:"خواندن موضوع انجام نشد",code:String(e.message||"forum")})}
}
async function forumCreateThread(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  const blocked=await forumCanPost(env,me);
  if(blocked)return sendJson(res,blocked.status,{error:blocked.error,code:blocked.code});
  const title=String(body.title||"").trim().slice(0,120);
  const text=String(body.body||"").trim();
  const category=FORUM_CATS.includes(body.category)?body.category:"عمومی";
  if(title.length<4)return sendJson(res,400,{error:"عنوان موضوع را کامل‌تر بنویس (حداقل ۴ حرف)",code:"forum-title"});
  const bad=forumTextOk(text,2,3000);
  if(bad)return sendJson(res,400,{error:bad,code:"forum-body"});
  if(!bumpCounter("forum-thread-"+me.uid,5))
    return sendJson(res,429,{error:"در یک ساعت حداکثر ۵ موضوع می‌توانی بسازی؛ کمی بعد دوباره تلاش کن",code:"forum-rate"});
  const id="ft-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const now=new Date().toISOString();
  const authorName=await forumAuthorName(env,me.uid);
  const w=await fsAdminPatchPath(env,"forum_threads/"+id,{
    title:{stringValue:title},body:{stringValue:text.slice(0,3000)},
    category:{stringValue:category},authorUid:{stringValue:me.uid},
    authorName:{stringValue:authorName},createdAt:{timestampValue:now},
    lastReplyAt:{timestampValue:now},replyCount:{integerValue:"0"},
    likeCount:{integerValue:"0"},pinned:{booleanValue:false},
    locked:{booleanValue:false},active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"ساختن موضوع انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true,thread:{id,title,body:text.slice(0,3000),category,
    authorName,authorUid:me.uid,createdAt:now,lastReplyAt:now,replyCount:0,likeCount:0,
    pinned:false,locked:false,mine:true,shareUrl:"https://mafiayab.onrender.com/#forum/"+id}});
}
async function forumReply(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  const blocked=await forumCanPost(env,me);
  if(blocked)return sendJson(res,blocked.status,{error:blocked.error,code:blocked.code});
  const threadId=String(body.threadId||"").trim();
  if(!forumIdOk(threadId))return sendJson(res,400,{error:"شناسه موضوع درست نیست",code:"forum-id"});
  const text=String(body.body||"").trim();
  const bad=forumTextOk(text,1,2000);
  if(bad)return sendJson(res,400,{error:bad,code:"forum-body"});
  const doc=await fsAdminGet(env,"forum_threads/"+encodeURIComponent(threadId));
  if(!doc.ok||!boolField(doc.data,"active"))return sendJson(res,404,{error:"این موضوع پیدا نشد",code:"forum-not-found"});
  if(boolField(doc.data,"locked")&&!me.isAdmin)
    return sendJson(res,403,{error:"این موضوع توسط مدیر قفل شده و پاسخ تازه نمی‌گیرد",code:"forum-locked"});
  if(!bumpCounter("forum-reply-"+me.uid,30))
    return sendJson(res,429,{error:"پاسخ‌هایت در این ساعت زیاد شده؛ کمی بعد دوباره تلاش کن",code:"forum-rate"});
  const id="fr-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const now=new Date().toISOString();
  const authorName=await forumAuthorName(env,me.uid);
  try{
    await fsCommit(env,[
      {update:{name:FS_DOC_PREFIX+"/forum_threads/"+threadId+"/replies/"+id,fields:{
        body:{stringValue:text.slice(0,2000)},authorUid:{stringValue:me.uid},
        authorName:{stringValue:authorName},createdAt:{timestampValue:now},
        likeCount:{integerValue:"0"},active:{booleanValue:true}}}},
      incWrite("forum_threads/"+threadId,{lastReplyAt:{timestampValue:now}},{replyCount:1}),
    ]);
  }catch(e){return sendJson(res,502,{error:"ثبت پاسخ انجام نشد",code:String(e.message||"forum")})}
  return sendJson(res,200,{ok:true,reply:{id,body:text.slice(0,2000),authorName,
    authorUid:me.uid,createdAt:now,likeCount:0,mine:true}});
}
async function forumLike(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  if(!me)return sendJson(res,401,{error:"برای لایک اول وارد حساب شو",code:"login-required"});
  const threadId=String(body.threadId||"").trim();
  const replyId=String(body.replyId||"").trim();
  if(!forumIdOk(threadId)||(replyId&&!replyIdOk(replyId)))
    return sendJson(res,400,{error:"شناسه درست نیست",code:"forum-id"});
  const targetPath=replyId?"forum_threads/"+threadId+"/replies/"+replyId:"forum_threads/"+threadId;
  const target=await fsAdminGet(env,targetPath);
  if(!target.ok||!boolField(target.data,"active"))
    return sendJson(res,404,{error:"این پیام پیدا نشد",code:"forum-not-found"});
  const likeId=(replyId?threadId+"_"+replyId:threadId)+"_"+me.uid.replace(/[^A-Za-z0-9_-]/g,"");
  const existing=await fsAdminGet(env,"forum_likes/"+encodeURIComponent(likeId));
  const now=new Date().toISOString();
  try{
    if(existing.ok){
      await fsCommit(env,[
        {delete:FS_DOC_PREFIX+"/forum_likes/"+likeId},
        incWrite(targetPath,{updatedAt:{timestampValue:now}},{likeCount:-1}),
      ]);
      return sendJson(res,200,{ok:true,liked:false,likeCount:Math.max(0,intField(target.data,"likeCount")-1)});
    }
    await fsCommit(env,[
      {update:{name:FS_DOC_PREFIX+"/forum_likes/"+likeId,fields:{
        uid:{stringValue:me.uid},threadId:{stringValue:threadId},
        replyId:{stringValue:replyId},createdAt:{timestampValue:now}}}},
      incWrite(targetPath,{updatedAt:{timestampValue:now}},{likeCount:1}),
    ]);
    return sendJson(res,200,{ok:true,liked:true,likeCount:intField(target.data,"likeCount")+1});
  }catch(e){return sendJson(res,502,{error:"ثبت لایک انجام نشد",code:String(e.message||"forum")})}
}
async function forumReport(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  if(!me)return sendJson(res,401,{error:"برای گزارش اول وارد حساب شو",code:"login-required"});
  const threadId=String(body.threadId||"").trim();
  const replyId=String(body.replyId||"").trim();
  if(!forumIdOk(threadId)||(replyId&&!replyIdOk(replyId)))
    return sendJson(res,400,{error:"شناسه درست نیست",code:"forum-id"});
  if(!bumpCounter("forum-report-"+me.uid,10))
    return sendJson(res,429,{error:"گزارش‌هایت در این ساعت زیاد شده است",code:"forum-rate"});
  const id="rp-"+Date.now().toString(36)+Math.random().toString(36).slice(2,8);
  const w=await fsAdminPatchPath(env,"forum_reports/"+id,{
    threadId:{stringValue:threadId},replyId:{stringValue:replyId},
    reporterUid:{stringValue:me.uid},
    reason:{stringValue:String(body.reason||"").trim().slice(0,300)},
    createdAt:{timestampValue:new Date().toISOString()},active:{booleanValue:true}});
  if(!w.ok)return sendJson(res,502,{error:"ثبت گزارش انجام نشد",code:"firestore-"+w.status});
  return sendJson(res,200,{ok:true});
}
async function forumDeleteOwn(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  if(!me)return sendJson(res,401,{error:"اول وارد حساب شو",code:"login-required"});
  const threadId=String(body.threadId||"").trim();
  const replyId=String(body.replyId||"").trim();
  if(!forumIdOk(threadId)||(replyId&&!replyIdOk(replyId)))
    return sendJson(res,400,{error:"شناسه درست نیست",code:"forum-id"});
  const path=replyId?"forum_threads/"+threadId+"/replies/"+replyId:"forum_threads/"+threadId;
  const doc=await fsAdminGet(env,path);
  if(!doc.ok||!boolField(doc.data,"active"))return sendJson(res,404,{error:"این پیام پیدا نشد",code:"forum-not-found"});
  if(!me.isAdmin&&strField(doc.data,"authorUid")!==me.uid)
    return sendJson(res,403,{error:"فقط نویسنده یا مدیر می‌تواند این پیام را حذف کند",code:"forum-not-owner"});
  try{
    const writes=[{update:{name:FS_DOC_PREFIX+"/"+path,
      fields:{active:{booleanValue:false}}},updateMask:{fieldPaths:["active"]}}];
    if(replyId)writes.push(incWrite("forum_threads/"+threadId,
      {updatedAt:{timestampValue:new Date().toISOString()}},{replyCount:-1}));
    await fsCommit(env,writes);
  }catch(e){return sendJson(res,502,{error:"حذف انجام نشد",code:String(e.message||"forum")})}
  return sendJson(res,200,{ok:true});
}
async function adminForumModerate(req,res,env){
  const body=await readBody(req,64*1024);
  const me=await forumMe(env,body);
  if(!me)return sendJson(res,401,{error:"نشست ورود معتبر نیست؛ دوباره وارد شوید",code:"auth-invalid"});
  if(!me.isAdmin)return sendJson(res,403,{error:"این بخش فقط برای مدیر سایت است",code:"admin-only"});
  const action=String(body.action||"");
  const threadId=String(body.threadId||"").trim();
  const replyId=String(body.replyId||"").trim();
  const uid=String(body.uid||"").trim();
  try{
    if(action==="ban"||action==="unban"){
      if(!uid||uid.length>128)return sendJson(res,400,{error:"شناسه کاربر درست نیست",code:"forum-uid"});
      if(await isAdminUid(env,uid))return sendJson(res,400,{error:"مدیر سایت را نمی‌شود از فروم بست",code:"forum-ban-admin"});
      const w=await fsAdminPatchPath(env,"forum_banned/"+encodeURIComponent(uid),{
        active:{booleanValue:action==="ban"},
        updatedAt:{timestampValue:new Date().toISOString()},
        byUid:{stringValue:me.uid}});
      if(!w.ok)throw new Error("firestore-"+w.status);
      return sendJson(res,200,{ok:true,action,uid});
    }
    if(!forumIdOk(threadId))return sendJson(res,400,{error:"شناسه موضوع درست نیست",code:"forum-id"});
    if(action==="pin"||action==="unpin"||action==="lock"||action==="unlock"||action==="delete-thread"){
      const field=action==="pin"||action==="unpin"?"pinned":action==="lock"||action==="unlock"?"locked":"active";
      const value=action==="pin"||action==="lock";
      const w=await fsAdminPatchPath(env,"forum_threads/"+encodeURIComponent(threadId),
        {[field]:{booleanValue:value}});
      if(!w.ok)throw new Error("firestore-"+w.status);
      return sendJson(res,200,{ok:true,action,threadId});
    }
    if(action==="delete-reply"){
      if(!replyIdOk(replyId))return sendJson(res,400,{error:"شناسه پاسخ درست نیست",code:"forum-id"});
      const doc=await fsAdminGet(env,"forum_threads/"+threadId+"/replies/"+replyId);
      const wasActive=doc.ok&&boolField(doc.data,"active");
      const writes=[{update:{name:FS_DOC_PREFIX+"/forum_threads/"+threadId+"/replies/"+replyId,
        fields:{active:{booleanValue:false}}},updateMask:{fieldPaths:["active"]}}];
      if(wasActive)writes.push(incWrite("forum_threads/"+threadId,
        {updatedAt:{timestampValue:new Date().toISOString()}},{replyCount:-1}));
      await fsCommit(env,writes);
      return sendJson(res,200,{ok:true,action,threadId,replyId});
    }
    if(action==="reports"){
      const tok=await adminToken(env);
      const r=await fetch(FS_BASE+"/forum_reports?pageSize=100",{headers:{Authorization:"Bearer "+tok}});
      const d=r.status===404?{}:await r.json().catch(()=>({}));
      const reports=(d.documents||[]).filter(x=>boolField(x,"active")).map(x=>({
        id:String(x.name||"").split("/").pop(),threadId:strField(x,"threadId"),
        replyId:strField(x,"replyId"),reason:strField(x,"reason"),
        createdAt:tsField(x,"createdAt")}))
        .sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt)));
      return sendJson(res,200,{ok:true,reports});
    }
    return sendJson(res,400,{error:"عمل مدیریت درست نیست",code:"forum-action"});
  }catch(e){return sendJson(res,502,{error:"مدیریت فروم انجام نشد",code:String(e.message||"forum")})}
}

// ---------- Online voice mafia game (in-memory rooms) ----------
const gameRooms=new Map();
const GAME_PHASES={lobby:"لابی",night:"شب",day:"روز — صحبت نوبتی",voting:"رأی‌گیری",defense:"دفاعیه",finalvote:"رأی نهایی",ended:"پایان بازی"};
function gameCode(){const c="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";let s="";for(let i=0;i<6;i++)s+=c[Math.floor(Math.random()*c.length)];return gameRooms.has(s)?gameCode():s}
function gamePrompt(r){
  if(r.phase==="lobby")return "منتظر بازیکن‌ها هستیم؛ کد اتاق را برای دوستانت بفرست.";
  if(r.phase==="night")return "🌙 شب شد؛ شهر می‌خوابد. فقط مافیاها با هم حرف می‌زنند و هدف شب را انتخاب می‌کنند.";
  if(r.phase==="day"){const sp=r.players.find(p=>p.id===r.speakerId);return "☀️ روز شد؛ شهر بیدار می‌شود."+(sp?(" نوبت صحبت "+sp.name+" است."):"")}
  if(r.phase==="voting")return "🗳️ رأی‌گیری شروع شد؛ هر بازیکن به یک نفر رأی می‌دهد.";
  if(r.phase==="defense"){const d=r.players.find(p=>p.id===r.defendantId);return "⚖️ دفاعیه"+(d?(" "+d.name):"")+"؛ فقط او صحبت می‌کند."}
  if(r.phase==="finalvote")return "🗳️ رأی نهایی؛ موافق خروج متهم رأی بده.";
  if(r.phase==="ended")return r.winner==="mafia"?"🔴 مافیا برنده شد!":"🔵 شهروندها برنده شدند!";
  return "";
}
function gameAlive(r){return r.players.filter(p=>p.alive)}
function gameCheckWin(r){
  const a=gameAlive(r),m=a.filter(p=>p.team==="mafia").length;
  if(m===0){r.phase="ended";r.winner="citizen";return true}
  if(m>=a.length-m){r.phase="ended";r.winner="mafia";return true}
  return false;
}
function gameSetPhase(r,phase,secs){
  r.phase=phase;r.phaseEndsAt=Date.now()+secs*1000;r.votes={};
  if(phase==="day"){const a=gameAlive(r);r.speakerIdx=0;r.speakerId=a[0]?a[0].id:null}
  if(phase!=="day")r.speakerId=null;
  r.log.push({t:Date.now(),text:gamePrompt(r)});if(r.log.length>60)r.log=r.log.slice(-60);
}
function gameAdvance(r){
  // timer/host advance: resolve current phase
  if(r.phase==="night"){
    const tally={};Object.values(r.nightVotes||{}).forEach(id=>tally[id]=(tally[id]||0)+1);
    let target=null,best=0;for(const[id,n]of Object.entries(tally))if(n>best){best=n;target=id}
    r.nightVotes={};
    const victim=r.players.find(p=>p.id===target&&p.alive);
    if(victim){victim.alive=false;r.log.push({t:Date.now(),text:"🌙 دیشب "+victim.name+" از بازی بیرون رفت. نقش او: "+(victim.role||"")})}
    else r.log.push({t:Date.now(),text:"🌙 دیشب کسی از بازی بیرون نرفت."});
    if(gameCheckWin(r))return;
    r.dayCount=(r.dayCount||0)+1;gameSetPhase(r,"day",Math.max(60,gameAlive(r).length*45));return;
  }
  if(r.phase==="day"){gameSetPhase(r,"voting",60);return}
  if(r.phase==="voting"){
    const tally={};Object.values(r.votes).forEach(id=>{if(id)tally[id]=(tally[id]||0)+1});
    let target=null,best=0;for(const[id,n]of Object.entries(tally))if(n>best){best=n;target=id}
    if(!target||best<2){r.log.push({t:Date.now(),text:"رأی کافی برای دفاعیه نبود؛ شب می‌شود."});gameSetPhase(r,"night",90);return}
    r.defendantId=target;gameSetPhase(r,"defense",60);return;
  }
  if(r.phase==="defense"){gameSetPhase(r,"finalvote",45);return}
  if(r.phase==="finalvote"){
    const yes=Object.values(r.votes).filter(v=>v==="yes").length;
    const alive=gameAlive(r).length;
    const d=r.players.find(p=>p.id===r.defendantId);
    if(d&&yes>alive/2){d.alive=false;r.log.push({t:Date.now(),text:"⚖️ "+d.name+" با رأی شهر بیرون رفت. نقش او: "+(d.role||"")})}
    else r.log.push({t:Date.now(),text:"متهم در بازی ماند؛ شب می‌شود."});
    r.defendantId=null;
    if(gameCheckWin(r))return;
    gameSetPhase(r,"night",90);return;
  }
}
function gamePublic(r,me){
  const now=Date.now();
  if(r.phase!=="lobby"&&r.phase!=="ended"&&r.phaseEndsAt&&now>r.phaseEndsAt){
    if(r.phase==="day"){
      const a=gameAlive(r);r.speakerIdx=(r.speakerIdx||0)+1;
      if(r.speakerIdx<a.length){r.speakerId=a[r.speakerIdx].id;r.phaseEndsAt=now+45000;r.log.push({t:now,text:"🎙️ نوبت صحبت "+a[r.speakerIdx].name+" است."})}
      else gameAdvance(r);
    } else gameAdvance(r);
  }
  const mySignals=(r.signals[me.id]||[]).splice(0);
  return {ok:true,code:r.code,scenario:r.scenario,phase:r.phase,phaseFa:GAME_PHASES[r.phase],
    prompt:gamePrompt(r),phaseEndsAt:r.phaseEndsAt,serverNow:now,dayCount:r.dayCount||0,
    hostId:r.hostId,defendantId:r.defendantId||null,speakerId:r.speakerId||null,winner:r.winner||null,
    players:r.players.map(p=>({id:p.id,name:p.name,alive:p.alive,muted:!!p.muted,role:(!p.alive||r.phase==="ended")?p.role:null,team:(!p.alive||r.phase==="ended")?p.team:null})),
    me:{id:me.id,name:me.name,role:me.role||null,team:me.team||null,alive:me.alive,isHost:r.hostId===me.id,
      mafiaTeammates:me.team==="mafia"?r.players.filter(p=>p.team==="mafia"&&p.id!==me.id).map(p=>p.name):[]},
    votes:Object.keys(r.votes||{}).length,myVote:(r.votes||{})[me.id]||null,
    nightVoteCount:Object.keys(r.nightVotes||{}).length,
    chat:r.chat.filter(c=>!c.night||me.team==='mafia').slice(-40),log:r.log.slice(-20),signals:mySignals};
}
function gameRoom(body,res){
  const r=gameRooms.get(String(body.code||"").toUpperCase().trim());
  if(!r){sendJson(res,404,{error:"اتاق پیدا نشد؛ کد را چک کن"});return null}
  const me=r.players.find(p=>p.id===body.playerId&&p.token===body.token);
  if(!me){sendJson(res,403,{error:"بازیکن این اتاق نیستی"});return null}
  r.touched=Date.now();return{r,me};
}
const gameAuthCache=new Map();
async function gameMember(env,body,res){
  const tok=String((body&&body.idToken)||"");
  if(!tok){sendJson(res,401,{error:"اول عضو شو و وارد حسابت شو",code:"login-required"});return null}
  const key=crypto.createHash("sha256").update(tok).digest("hex");
  const hit=gameAuthCache.get(key);
  if(hit&&hit.exp>Date.now()){
    if(hit.checkedAt&&Date.now()-hit.checkedAt>60000){
      hit.checkedAt=Date.now();
      if(await userBlocked(env,hit.uid).catch(()=>false)){sendJson(res,403,{error:"حساب تو توسط مدیر سایت بسته شده است",code:"account-blocked"});return null}
    }
    return hit.uid;
  }
  const auth=await verifyIdToken(env,tok).catch(()=>null);
  if(!auth||!auth.uid){sendJson(res,401,{error:"ورودت معتبر نیست؛ دوباره وارد حسابت شو",code:"login-required"});return null}
  if(gameAuthCache.size>500)gameAuthCache.clear();
  if(await userBlocked(env,auth.uid).catch(()=>false)){sendJson(res,403,{error:"حساب تو توسط مدیر سایت بسته شده است",code:"account-blocked"});return null}
  gameAuthCache.set(key,{uid:auth.uid,exp:Date.now()+5*60*1000,checkedAt:Date.now()});
  return auth.uid;
}
async function gameCreate(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const uid=await gameMember(env,body,res);if(!uid)return;
  const name=String(body.name||"").trim().slice(0,30);if(!name)return sendJson(res,400,{error:"اسمت را بنویس"});
  const roles=Array.isArray(body.roles)?body.roles.slice(0,20).map(x=>({name:String(x.name||"").slice(0,40),team:["mafia","citizen","independent"].includes(x.team)?x.team:"citizen"})).filter(x=>x.name):[];
  if(roles.length<5)return sendJson(res,400,{error:"حداقل ۵ نقش لازم است"});
  // cleanup stale rooms
  for(const[k,v]of gameRooms)if(Date.now()-v.touched>3*3600*1000)gameRooms.delete(k);
  const code=gameCode();const id=crypto.randomBytes(6).toString("hex"),token=crypto.randomBytes(12).toString("hex");
  const r={code,scenario:String(body.scenario||"کلاسیک").slice(0,60),roles,phase:"lobby",phaseEndsAt:0,
    hostId:id,players:[{id,token,uid,name,alive:true,role:null,team:null,muted:false}],
    votes:{},nightVotes:{},chat:[],log:[{t:Date.now(),text:"اتاق ساخته شد؛ کد دعوت: "+code}],signals:{},touched:Date.now(),dayCount:0};
  gameRooms.set(code,r);
  return sendJson(res,200,{ok:true,code,playerId:id,token,state:gamePublic(r,r.players[0])});
}
async function gameJoin(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const uid=await gameMember(env,body,res);if(!uid)return;
  const r=gameRooms.get(String(body.code||"").toUpperCase().trim());
  if(!r)return sendJson(res,404,{error:"اتاق پیدا نشد؛ کد را چک کن"});
  const name=String(body.name||"").trim().slice(0,30);if(!name)return sendJson(res,400,{error:"اسمت را بنویس"});
  if(r.phase!=="lobby")return sendJson(res,400,{error:"بازی شروع شده؛ نمی‌شود وسط بازی وارد شد"});
  if(r.players.some(p=>p.uid===uid))return sendJson(res,409,{error:"با این حساب قبلاً وارد این اتاق شده‌ای"});
  if(r.players.length>=r.roles.length)return sendJson(res,400,{error:"اتاق پر است ("+r.roles.length+" نفر)"});
  const id=crypto.randomBytes(6).toString("hex"),token=crypto.randomBytes(12).toString("hex");
  const me={id,token,uid,name,alive:true,role:null,team:null,muted:false};
  r.players.push(me);r.touched=Date.now();
  r.log.push({t:Date.now(),text:name+" وارد اتاق شد."});
  return sendJson(res,200,{ok:true,code:r.code,playerId:id,token,state:gamePublic(r,me)});
}
async function gameState(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const uid=await gameMember(env,body,res);if(!uid)return;
  const g=gameRoom(body,res);if(!g)return;
  if(g.me.uid&&g.me.uid!==uid)return sendJson(res,403,{error:"این بازیکن با حساب دیگری وارد شده است"});
  return sendJson(res,200,gamePublic(g.r,g.me));
}
async function gameAction(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const uid=await gameMember(env,body,res);if(!uid)return;
  const g=gameRoom(body,res);if(!g)return;const{r,me}=g;
  if(me.uid&&me.uid!==uid)return sendJson(res,403,{error:"این بازیکن با حساب دیگری وارد شده است"});
  const act=String(body.action||"");
  if(act==="signal"){
    const to=String(body.to||"");if(!r.players.some(p=>p.id===to))return sendJson(res,400,{error:"گیرنده نیست"});
    (r.signals[to]=r.signals[to]||[]).push({from:me.id,data:body.data});
    if(r.signals[to].length>200)r.signals[to]=r.signals[to].slice(-200);
    return sendJson(res,200,{ok:true});
  }
  if(act==="mute"){me.muted=!!body.muted;return sendJson(res,200,gamePublic(r,me))}
  if(act==="chat"){
    const text=String(body.text||"").trim().slice(0,300);if(!text)return sendJson(res,400,{error:"پیام خالی است"});
    if(r.phase==="night"&&me.team!=="mafia")return sendJson(res,400,{error:"شب فقط مافیاها حرف می‌زنند"});
    r.chat.push({t:Date.now(),from:me.name,text,night:r.phase==="night"});
    if(r.chat.length>120)r.chat=r.chat.slice(-120);
    return sendJson(res,200,gamePublic(r,me));
  }
  if(act==="vote"){
    if(!me.alive)return sendJson(res,400,{error:"از بازی بیرون رفته‌ای"});
    if(r.phase==="voting"){const t=r.players.find(p=>p.id===body.target&&p.alive);if(!t)return sendJson(res,400,{error:"هدف رأی درست نیست"});r.votes[me.id]=t.id}
    else if(r.phase==="finalvote"){r.votes[me.id]=body.target==="yes"?"yes":"no"}
    else return sendJson(res,400,{error:"الان وقت رأی‌گیری نیست"});
    return sendJson(res,200,gamePublic(r,me));
  }
  if(act==="nightVote"){
    if(r.phase!=="night"||me.team!=="mafia"||!me.alive)return sendJson(res,400,{error:"فقط مافیای زنده در شب انتخاب می‌کند"});
    const t=r.players.find(p=>p.id===body.target&&p.alive&&p.team!=="mafia");if(!t)return sendJson(res,400,{error:"هدف شب درست نیست"});
    r.nightVotes[me.id]=t.id;return sendJson(res,200,gamePublic(r,me));
  }
  if(act==="start"){
    if(r.hostId!==me.id)return sendJson(res,403,{error:"فقط سازنده اتاق بازی را شروع می‌کند"});
    if(r.players.length<5)return sendJson(res,400,{error:"حداقل ۵ بازیکن لازم است"});
    const deck=r.roles.slice(0,r.players.length);
    // ensure at least one mafia
    if(!deck.some(x=>x.team==="mafia"))deck[0]={name:"مافیا",team:"mafia"};
    for(let i=deck.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[deck[i],deck[j]]=[deck[j],deck[i]]}
    r.players.forEach((p,i)=>{p.role=deck[i].name;p.team=deck[i].team;p.alive=true});
    r.winner=null;r.dayCount=0;r.nightVotes={};
    gameSetPhase(r,"night",90);
    return sendJson(res,200,gamePublic(r,me));
  }
  if(act==="next"){
    if(r.hostId!==me.id)return sendJson(res,403,{error:"فقط سازنده اتاق مرحله بعد را می‌زند"});
    if(r.phase==="day"){
      const a=gameAlive(r);r.speakerIdx=(r.speakerIdx||0)+1;
      if(r.speakerIdx<a.length){r.speakerId=a[r.speakerIdx].id;r.phaseEndsAt=Date.now()+45000;r.log.push({t:Date.now(),text:"🎙️ نوبت صحبت "+a[r.speakerIdx].name+" است."})}
      else gameAdvance(r);
    } else if(r.phase!=="lobby"&&r.phase!=="ended")gameAdvance(r);
    return sendJson(res,200,gamePublic(r,me));
  }
  if(act==="leave"){
    r.players=r.players.filter(p=>p.id!==me.id);
    if(r.hostId===me.id&&r.players[0])r.hostId=r.players[0].id;
    if(!r.players.length)gameRooms.delete(r.code);
    return sendJson(res,200,{ok:true,left:true});
  }
  return sendJson(res,400,{error:"عمل نامعلوم"});
}

// ---------- In-person QR room (moderator deals roles to phones) ----------
const qrRooms=new Map();
function qrCodeGen(){const c="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";let s="";for(let i=0;i<6;i++)s+=c[Math.floor(Math.random()*c.length)];return qrRooms.has(s)?qrCodeGen():s}
function qrPublic(r,me,isMod){
  return {ok:true,code:r.code,scenario:r.scenario,count:r.count,phase:r.phase,round:r.round||1,
    players:r.players.map(p=>({id:p.id,name:p.name,role:(isMod&&r.phase==="dealt")?p.role:null,team:(isMod&&r.phase==="dealt")?p.team:null})),
    joined:r.players.length,
    me:me?{id:me.id,name:me.name,role:r.phase==="dealt"?me.role:null,team:r.phase==="dealt"?me.team:null,
      mafiaTeammates:(r.phase==="dealt"&&me.team==="mafia")?r.players.filter(p=>p.team==="mafia"&&p.id!==me.id).map(p=>p.name):[]}:null,
    isModerator:!!isMod};
}
async function qrCreate(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const uid=await gameMember(env,body,res);if(!uid)return;
  const roles=Array.isArray(body.roles)?body.roles.slice(0,30).map(x=>({name:String(x.name||"").slice(0,40),team:["mafia","citizen","independent"].includes(x.team)?x.team:"citizen"})).filter(x=>x.name):[];
  if(roles.length<5)return sendJson(res,400,{error:"حداقل ۵ بازیکن لازم است"});
  for(const[k,v]of qrRooms)if(Date.now()-v.touched>6*3600*1000)qrRooms.delete(k);
  const code=qrCodeGen();const modToken=crypto.randomBytes(16).toString("hex");
  const r={code,scenario:String(body.scenario||"کلاسیک").slice(0,60),roles,count:roles.length,phase:"lobby",round:1,
    modUid:uid,modToken,players:[],touched:Date.now()};
  qrRooms.set(code,r);
  return sendJson(res,200,{ok:true,code,modToken,state:qrPublic(r,null,true)});
}
function qrFind(body,res){
  const r=qrRooms.get(String(body.code||"").toUpperCase().trim());
  if(!r){sendJson(res,404,{error:"اتاق QR پیدا نشد؛ کد را چک کن"});return null}
  r.touched=Date.now();return r;
}
async function qrJoin(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const r=qrFind(body,res);if(!r)return;
  const name=String(body.name||"").trim().slice(0,30);if(!name)return sendJson(res,400,{error:"اسمت را بنویس"});
  if(r.phase!=="lobby")return sendJson(res,400,{error:"نقش‌ها پخش شده؛ برای دور بعد صبر کن تا گرداننده اتاق را دوباره باز کند"});
  if(r.players.length>=r.count)return sendJson(res,400,{error:"اتاق پر است ("+r.count+" نفر)"});
  if(r.players.some(p=>p.name===name))return sendJson(res,409,{error:"این اسم قبلاً وارد اتاق شده؛ اسم دیگری بنویس"});
  const id=crypto.randomBytes(6).toString("hex"),token=crypto.randomBytes(12).toString("hex");
  const me={id,token,name,role:null,team:null};r.players.push(me);
  return sendJson(res,200,{ok:true,code:r.code,playerId:id,token,state:qrPublic(r,me,false)});
}
async function qrState(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const r=qrFind(body,res);if(!r)return;
  if(body.modToken&&body.modToken===r.modToken)return sendJson(res,200,qrPublic(r,null,true));
  const me=r.players.find(p=>p.id===body.playerId&&p.token===body.token);
  if(!me)return sendJson(res,403,{error:"بازیکن این اتاق نیستی"});
  return sendJson(res,200,qrPublic(r,me,false));
}
async function qrAction(req,res,env){
  const body=await readBody(req).catch(()=>({}));
  const r=qrFind(body,res);if(!r)return;
  const act=String(body.action||"");
  if(act==="leave"){
    const me=r.players.find(p=>p.id===body.playerId&&p.token===body.token);
    if(me&&r.phase==="lobby")r.players=r.players.filter(p=>p.id!==me.id);
    return sendJson(res,200,{ok:true,left:true});
  }
  if(!body.modToken||body.modToken!==r.modToken)return sendJson(res,403,{error:"فقط گرداننده این اتاق این کار را می‌کند"});
  if(act==="deal"){
    if(r.players.length<5)return sendJson(res,400,{error:"حداقل ۵ بازیکن باید وارد شده باشند؛ الان "+r.players.length+" نفرند"});
    const n=r.players.length;
    const mafiaRoles=r.roles.filter(x=>x.team==="mafia"),otherRoles=r.roles.filter(x=>x.team!=="mafia");
    const mCount=Math.min(mafiaRoles.length,Math.max(1,Math.round(n/4)));
    let deck=[...mafiaRoles.slice(0,mCount),...otherRoles.slice(0,n-mCount)];
    while(deck.length<n)deck.push({name:"شهروند ساده",team:"citizen"});
    for(let i=deck.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[deck[i],deck[j]]=[deck[j],deck[i]]}
    r.players.forEach((p,i)=>{p.role=deck[i].name;p.team=deck[i].team});
    r.phase="dealt";
    return sendJson(res,200,qrPublic(r,null,true));
  }
  if(act==="restart"){
    r.phase="lobby";r.round=(r.round||1)+1;r.players.forEach(p=>{p.role=null;p.team=null});
    return sendJson(res,200,qrPublic(r,null,true));
  }
  if(act==="kick"){
    if(r.phase!=="lobby")return sendJson(res,400,{error:"بعد از پخش نقش نمی‌شود بازیکن حذف کرد؛ اول دور را دوباره باز کن"});
    r.players=r.players.filter(p=>p.id!==body.target);
    return sendJson(res,200,qrPublic(r,null,true));
  }
  if(act==="close"){qrRooms.delete(r.code);return sendJson(res,200,{ok:true,closed:true})}
  return sendJson(res,400,{error:"عمل نامعلوم"});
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
      if (req.method === "POST" && url.pathname === "/profile") {
        return await getProfile(req, res, env);
      }
      if (req.method === "POST" && url.pathname === "/profile/save") {
        return await saveProfile(req, res, env);
      }
      if (req.method === "POST" && url.pathname === "/profile/settings") return await saveSettings(req,res,env);
      if (req.method === "POST" && url.pathname === "/profile/email") return await changeEmail(req,res,env);
      if (req.method === "POST" && url.pathname === "/set-password") return await setPassword(req,res,env);
      if (req.method === "POST" && url.pathname === "/merge-account") return await mergeAccount(req,res,env);
      if (req.method === "POST" && url.pathname === "/login-password") return await loginPassword(req,res,env);
      if (req.method === "POST" && url.pathname === "/forgot-password") return await forgotPassword(req,res,env);
      if (req.method === "POST" && url.pathname === "/favorites") return await getFavorites(req,res,env);
      if (req.method === "POST" && url.pathname === "/favorites/toggle") return await toggleFavorite(req,res,env);
      if (req.method === "POST" && url.pathname === "/reactions") return await getReaction(req,res,env);
      if (req.method === "POST" && url.pathname === "/votes/delete") return await deleteVote(req,res,env);
      if (req.method === "POST" && url.pathname === "/reactions/top") return await topRoleReactions(req,res,env);
      if (req.method === "POST" && url.pathname === "/reactions/toggle") return await toggleReaction(req,res,env);
      if (req.method === "POST" && url.pathname === "/polls") return await getPolls(req,res,env);
      if (req.method === "POST" && url.pathname === "/polls/vote") return await votePoll(req,res,env);
      if (req.method === "POST" && url.pathname === "/visits") return await recordVisit(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/stats") return await adminStats(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/users") return await adminUsers(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/user/action") return await adminUserAction(req,res,env);
      if (req.method === "POST" && url.pathname === "/broadcasts") return await publicBroadcasts(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/broadcasts") return await adminBroadcasts(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/broadcast") return await adminBroadcastSend(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/broadcast/delete") return await adminBroadcastDelete(req,res,env);
      if (req.method === "POST" && url.pathname === "/suggested-pages") return await publicSuggested(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/suggested-pages") return await adminSuggested(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/suggested-page") return await adminSuggestedAdd(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/suggested-page/delete") return await adminSuggestedDelete(req,res,env);
      if (req.method === "POST" && url.pathname === "/scenes") return await publicScenes(req,res,env);
      if (req.method === "POST" && url.pathname === "/scene-likes") return await sceneLikes(req,res,env);
      if (req.method === "POST" && url.pathname === "/scene-like") return await sceneLikeToggle(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/scenes") return await adminScenes(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/scene") return await adminSceneAdd(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/scene/delete") return await adminSceneDelete(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/scene/upload") return await adminSceneUpload(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/threads") return await forumThreads(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/thread") return await forumThread(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/thread/create") return await forumCreateThread(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/reply") return await forumReply(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/like") return await forumLike(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/report") return await forumReport(req,res,env);
      if (req.method === "POST" && url.pathname === "/forum/delete") return await forumDeleteOwn(req,res,env);
      if (req.method === "POST" && url.pathname === "/admin/forum/moderate") return await adminForumModerate(req,res,env);
      if (req.method === "POST" && url.pathname === "/game/create") return await gameCreate(req,res,env);
      if (req.method === "POST" && url.pathname === "/game/join") return await gameJoin(req,res,env);
      if (req.method === "POST" && url.pathname === "/game/state") return await gameState(req,res,env);
      if (req.method === "POST" && url.pathname === "/game/action") return await gameAction(req,res,env);
      if (req.method === "POST" && url.pathname === "/qr/create") return await qrCreate(req,res,env);
      if (req.method === "POST" && url.pathname === "/qr/join") return await qrJoin(req,res,env);
      if (req.method === "POST" && url.pathname === "/qr/state") return await qrState(req,res,env);
      if (req.method === "POST" && url.pathname === "/qr/action") return await qrAction(req,res,env);
      if (req.method === "GET" && url.pathname.startsWith("/scene-media/")) return await sceneMedia(req,res,env,url.pathname.slice(13));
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
