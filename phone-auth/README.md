# سرور ورود با تلفن مافیایاب (نسخه Node برای هاست ایرانی)

همان کد Cloudflare Worker، منتقل‌شده به Node.js بدون هیچ پکیج اضافه‌ای
(فقط کتابخانه‌های خود Node) تا روی هاست ارزان ایرانی هم سبک اجرا شود:
سرورها (cPanel / Setup Node.js App)، دارکوب، لیارا یا هر PaaS دیگر.

- قالب پیامک SMS.ir امروز ۲۷ دسامبر ۲۰۲۶ تأیید شد.
- کلید API امروز ساخته و در ذخیره امن نگه داشته شد؛ در این پوشه نیست.
- کد ۶ رقمی، ۵ دقیقه اعتبار، فقط هش کد در حافظه نگه داشته می‌شود.
- ارسال دوباره هر شماره: حداقل ۶۰ ثانیه فاصله، حداکثر ۵ بار در ساعت.
- هر IP: حداکثر ۲۰ درخواست کد در ساعت؛ حداکثر ۵ تلاش اشتباه برای هر کد.
- بعد از ورود موفق، Firebase custom token با uid پایدار
  `phone_98xxxxxxxxxx` ساخته و **همان‌جا روی سرور** با Identity Toolkit
  عوض می‌شود؛ برنامه `{uid, idToken, refreshToken, expiresIn}` می‌گیرد
  و نشست را خودش نگه می‌دارد. دلیل: دامنه ورود SDK فایربیس
  (www.googleapis.com) از ایران 403 می‌دهد و ورود بدون VPN ممکن نیست.
- `POST /refresh-token {refreshToken}` توکن تازه می‌دهد.

## متغیرهای محیطی (در پنل هاست، نه در کد و نه در برنامه)

| نام | مقدار |
|---|---|
| `SMSIR_API_KEY` | کلید API پنل SMS.ir |
| `SMSIR_TEMPLATE_ID` | شماره قالب تأییدشده (633321 — هنگام راه‌اندازی در پنل دوباره چک شود) |
| `SMSIR_CODE_PARAM` | `CODE` |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | کل JSON حساب سرویس فایربیس، یک‌خطی |
| `OTP_PEPPER` | یک رشته تصادفی بلند |

## راه‌اندازی روی سرورها (cPanel)

1. در File Manager یک پوشه بیرون از `public_html` بساز (مثلاً `phone-auth`)
   و `app.js` و `package.json` را آنجا آپلود کن.
2. در cPanel روی **Setup Node.js App** بزن: نسخه Node را ۲۰ انتخاب کن،
   Application root همان پوشه، Application URL دامنه/زیردامنه،
   Application startup file = `app.js`.
3. همان‌جا متغیرهای محیطی بالا را یکی‌یکی اضافه کن.
4. دکمه **Restart** را بزن. نیازی به Run NPM Install نیست (پکیجی ندارد).
5. تست: `https://<دامنه>/health` باید `{"ok":true,...}` بدهد.

## تست محلی

```bash
node app.js
curl http://localhost:3000/health
curl -X POST http://localhost:3000/send-code -H 'Content-Type: application/json' \
  -d '{"phone":"09123456789"}'
curl -X POST http://localhost:3000/verify-code -H 'Content-Type: application/json' \
  -d '{"phone":"09123456789","code":"123456"}'
```

آدرس نهایی سرور در ساخت نسخه بعدی برنامه با `PHONE_AUTH_BASE_URL` داده
می‌شود. چون آدرس داخل APK می‌نشیند، دامنه اختصاصی `.ir` بهتر از
زیردامنه موقت است: اگر بعداً هاست عوض شود، فقط DNS دامنه عوض می‌شود و
نسخه‌های قبلی برنامه هم کار می‌کنند.
