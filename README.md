# نصب‌گر Fragment Ads

این مخزن نصب‌کننده‌ای برای Ubuntu دارای `systemd` است: روی سرور تازه Sanaei 3x-ui را از انتشار رسمی نصب می‌کند؛ اگر نصب سازگار Sanaei از قبل وجود داشته باشد، از نصب یا ارتقای پنل صرف‌نظر می‌کند. سپس فقط دستهٔ تبلیغات را از پنج VLESS outbound موجود در یک feed JSON به‌صورت متوازن عبور می‌دهد. ترافیک عادی مستقیم می‌ماند؛ social و Telegram مسدود می‌شوند. اسکریپت‌ها صرفاً روی سروری اجرا می‌شوند که مدیر آن‌ها را صریحاً اجرا کند؛ این مخزن هیچ VPS واقعی را تغییر نمی‌دهد.

## نصب

روی Ubuntu تازه، این فرمان را در یک ترمینال SSH تعاملی با PTY اجرا کنید. Bootstrap ابتدا در یک فایل موقت دانلود و سپس از همان فایل اجرا می‌شود تا ورودی ترمینال برای URL feed آزاد بماند. نصب‌گر از controlling TTY و در صورت نبود آن از stdin متصل به TTY استفاده می‌کند؛ در هر دو حالت echo ورودی خاموش است. بعد از آماده‌شدن Sanaei، پیام روشنی برای واردکردن URL HTTPS و فشردن Enter می‌بینید. فایل موقت پس از پایان اجرا پاک می‌شود. اگر stdin به TTY وصل نیست، پیش از اجرا دوباره با `ssh -t` وصل شوید:

```bash
(
  bootstrap="$(mktemp)" || exit 1
  trap 'rm -f "$bootstrap"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 \
    'https://raw.githubusercontent.com/mehmetdeveloperteam/Fragment_Ads/mehmetdeveloperteam-one-command-fragment-ads/bootstrap.sh' \
    -o "$bootstrap" &&
    sudo bash "$bootstrap"
)
```

Bootstrap فقط Ubuntu مجهز به `systemd`، Python 3.10+ و معماری‌های `x86_64` یا `ARM64` را می‌پذیرد؛ archive مخزن را از GitHub می‌گیرد و مسیرها و انواع فایل‌های داخل آن را پیش از استخراج کنترل می‌کند. نصب تازه به Sanaei `v3.4.2` (با Xray-core `v26.6.27`) pin شده است: core از `v26.7.11` به بعد VLESS بدون TLS به مقصد عمومی را رد می‌کند و `v3.5.0` به بعد از آن core جدیدتر استفاده می‌کند. نسخهٔ pin‌شده عمداً برای feedهای public no-TLS است؛ archive رسمی از GitHub دریافت و SHA-256 آن با digest منتشرشده در GitHub Releases API کنترل می‌شود، سپس مسیرهای archive نیز بررسی می‌شوند. مشخصات ورود پنل تازه به‌طور تصادفی ساخته و root-only در `/etc/x-ui/panel-credentials.env` ذخیره می‌شوند. نصب موجود باید ساختار، دیتابیس، template، سرویس و Xray سازگار داشته باشد؛ در غیر این صورت نصب‌گر پیش از تغییر فایل‌ها متوقف می‌شود. نسخهٔ موجود Xray `v26.7.11` یا جدیدتر را downgrade نمی‌کنیم؛ پیام خطا درخواست نصب تازه با نسخهٔ pin‌شده یا تصمیم جداگانه برای downgrade می‌دهد. نصب یا ارتقای Sanaei موجود انجام نمی‌شود.

در Sanaei تازه، هنگام اولین راه‌اندازی ممکن است `xrayTemplateConfig` هنوز در دیتابیس وجود نداشته باشد. در این حالت از [template پیش‌فرض Sanaei `v3.4.2`](https://github.com/MHSanaei/3x-ui/blob/v3.4.2/internal/web/service/config.json) استفاده می‌شود؛ نسخهٔ همراه مخزن قبل از استفاده با SHA-256 ثابت بررسی می‌شود. برای ادامهٔ همین نصب نیمه‌کاره، فقط وقتی فایل credential تولیدشدهٔ root-only معتبر باشد، نصب‌گر بدون نصب مجدد پنل ادامه می‌دهد. دیتابیس ابتدا backup می‌شود؛ template فقط پس از اعتبارسنجی feed و موفقیت `xray run -test`، در تراکنش و با درج ردیف مفقود همگام می‌شود. نصب Sanaei موجود یا دارای template خراب با این مسیر تغییر داده نمی‌شود.

در نصب تازه، پنل ابتدا نصب و راه‌اندازی می‌شود و بعد فقط نشانی HTTPS فایل JSON روی پورت 443 به‌شکل ورودی مخفی پرسیده می‌شود؛ پراکسی، SOCKS یا HTTP prompt ندارد. لینک در خروجی یا log چاپ نمی‌شود و با مجوز root-only در `/etc/x-ui/ads-feed.url` ذخیره می‌شود. URL باید به نشانی عمومی resolve شود؛ میزبان محلی، خصوصی یا link-local پذیرفته نمی‌شود.

## قالب و اعتبارسنجی feed

Feed باید JSON معتبر UTF-8 و شامل دقیقاً پنج endpoint باشد؛ قالب سادهٔ پنج VLESS outbound در ریشه یا ویژگی `outbounds` پذیرفته می‌شود. قالب config کامل نیز فقط به‌صورت آرایهٔ دقیقاً پنج config Xray در ریشه پذیرفته می‌شود: هر config باید یک VLESS با tag برابر `proxy` و یک freedom با tag برابر `legacy-vless-transport` داشته باشد. در این قالب، تنها `settings.redirect` از dependency پذیرفته می‌شود؛ باید IPv4 عمومی با پورت معتبر باشد و مقدار هر پنج مورد یکسان باشد. VLESS باید به همین dependency با `sockopt.dialerProxy` اشاره کند و از TCP با header نوع `none` استفاده کند. فقط endpointهای whitelistشده ساخته می‌شوند؛ `inbounds`، `routing`، log، mux، outboundهای دیگر و هر تنظیم دلخواه دیگری از configهای ورودی وارد Xray نمی‌شوند.

برای هر endpoint فقط یک سرور و یک user پذیرفته می‌شود؛ رمزگذاری VLESS باید `none` باشد. در قالب config کامل، حذف security معادل `none` است. این نیاز به pin نسخه مربوط به محدودیت Xray برای VLESS عمومی بدون TLS است، نه قابلیت پنل Sanaei. TLS ناامن، flow/transport نامعتبر، JSON خراب، UUID نامعتبر، dependency ناسازگار و تعداد endpoint متفاوت از پنج باعث توقف می‌شود. قالب ساده همچنان TCP، WebSocket یا gRPC با security نوع none، TLS یا REALITY را می‌پذیرد.

پس از اعتبارسنجی کامل، JSON خام در `/opt/xui-egress/feed.json` با مجوز `0600` ذخیره می‌شود. UUIDهای استخراج‌شده فقط در فایل‌های موقت root-only و دیتابیس Sanaei در `/etc/x-ui/x-ui.db` قرار می‌گیرند. URL، JSON feed، UUID یا جزئیات پاسخ feed در خروجی/log چاپ نمی‌شود. از کپی‌کردن feed یا UUID در issue، README یا commit عمومی خودداری کنید.

در پایان موفق نصب تازه، URL پنل، نام کاربری و گذرواژهٔ تصادفی روی terminal نمایش داده می‌شوند؛ آن‌ها را در محل امن نگه دارید. گذرواژه در log ثبت نمی‌شود و فایل `/etc/x-ui/panel-credentials.env` نیز root-only است. در نصب Sanaei موجود، هیچ credentialی تغییر نمی‌کند و نصب‌گر صریحاً اعلام می‌کند که اطلاعات فعلی بدون تغییر مانده‌اند.

## مسیرها و رفتار ترافیک

- outboundهای ساخته‌شده از پنج endpoint در balancer Xray قرار می‌گیرند؛ انتخاب تصادفی بین هر پنج endpoint انجام می‌شود.
- `CATEGORY-ADS-ALL` از geosite Chocolate4U به این balancer می‌رود.
- محافظ‌های private-IP و BitTorrent حفظ می‌شوند؛ قاعده‌های social و Telegram و سپس تبلیغات بلافاصله بعد از آن‌ها قرار می‌گیرند تا ruleهای معمولی بعدی نتوانند ترافیک تبلیغاتی را از مسیر مستقیم عبور دهند.
- سایر ترافیک عادی از outbound مستقیم استفاده می‌کند. قاعدهٔ catch-all غیرمستقیم ناسازگار است و باعث توقف می‌شود.
- برای تشخیص مقصد دامنه‌ای، sniffing inboundهای موجود با `routeOnly` فعال می‌شود. sniffing مقصد اتصال را تغییر نمی‌دهد.
- inboundهای جدیدی که بعداً در پنل می‌سازید به‌طور خودکار از این تغییرات ارث نمی‌برند؛ برای مسیریابی دامنه‌ای، sniffing را در تنظیمات همان inbound فعال کنید.
- UDP/QUIC تضمین نمی‌شود؛ پشتیبانی آن به transport/security واقعی endpointها و نسخهٔ Xray وابسته است. نصب‌گر عمداً UDP را مفروض نمی‌گیرد.

Geodata تبلیغات و social از Chocolate4U گرفته می‌شود. نصب‌گر دسته‌های upstream شامل `CATEGORY-ADS-ALL`، `CATEGORY-SOCIAL-MEDIA-!CN`، `CATEGORY-SOCIAL-MEDIA-CN`، `CATEGORY-SOCIAL-MEDIA-IR` و `TELEGRAM` را در geosite و `TELEGRAM` را در geoip بررسی می‌کند؛ بررسی نام دسته‌ها نسبت به بزرگی/کوچکی حروف حساس نیست. چون Xray `!` را در نام دستهٔ ext نمی‌پذیرد، پس از بررسی checksum، نام `CATEGORY-SOCIAL-MEDIA-!CN` در نسخهٔ محلی geosite به `CATEGORY-SOCIAL-MEDIA-NON-CN` تبدیل می‌شود؛ رکوردها و دامنه‌های آن تغییر نمی‌کنند. SHA-256 sidecar upstream پیش از این تبدیل بررسی می‌شود؛ checksum ناموجود/نامعتبر یا دستهٔ مفقود باعث توقف می‌شود. فایل‌های پایهٔ geoip/geosite Sanaei نیز برای محافظ‌های داخلی در کنار فایل‌های Chocolate4U باقی می‌مانند.

## همگام‌سازی و زمان‌بندی feed

در نصب تازه، پس از دریافت، اعتبارسنجی و همگام‌سازی موفق feed، نصب‌کننده timer سیستم را به‌طور پیش‌فرض فعال می‌کند تا URL ذخیره‌شده در هر اجرا واقعاً از شبکه دریافت شود و feed در دقیقه‌های مضرب ۵ با دقت ۱ ثانیه دوباره بررسی شود. زمان‌بندی از `OnCalendar` استفاده می‌کند تا هر بار اجرای واحد، اجرای بعدی را تقویمی نگه دارد؛ پیش از نصب، عبارت تقویمی با `systemd-analyze calendar` اعتبارسنجی می‌شود، و پس از فعال‌سازی helper خروجی `systemctl list-timers` را بررسی می‌کند و تنها در صورت وجود next trigger موفقیت اعلام می‌کند. درخواست HTTP با هدرهای منع cache ارسال می‌شود. endpointهای معتبرِ تغییرکرده، outboundهای مدیریت‌شده را در `xrayTemplateConfig` جایگزین می‌کنند؛ همین template منبع فهرست Sanaei در `/panel/outbound` است. اگر feed و template تغییری نکرده باشند، config به‌روزرسانی یا سرویس restart نمی‌شود. اگر fetch یا اعتبارسنجی اولیه ناموفق باشد، timer فعال نمی‌شود؛ timer قبلی نیز پیش از بررسی متوقف و غیرفعال می‌شود. این زمان‌بندی geodata یا نسخهٔ Sanaei را به‌روز نمی‌کند.

برای اجرای فوری همگام‌سازی دستی feed ذخیره‌شده:

```bash
sudo fragment-ads-update-feed
```

این دستور URL ذخیره‌شده را بدون نمایش دریافت می‌کند، پاسخ کامل و هر پنج endpoint را اعتبارسنجی می‌کند، template candidate را می‌سازد و با `xray run -test` می‌آزماید. سپس از دیتابیس/template/feed نسخهٔ پشتیبان می‌گیرد، feed را اتمیک جایگزین و `xrayTemplateConfig` را در تراکنش SQLite همگام می‌کند. فقط تغییر در payload یا template موجب restart می‌شود؛ سرویس غیرفعال پیش از اجرا غیرفعال می‌ماند. خطای fetch، schema، checksum، Xray یا runtime باعث rollback به feed و template قبلی می‌شود. پیام خطا عمداً URL و محتوای محرمانه را حذف می‌کند.

برای به‌روزرسانی جداگانهٔ geodata:

```bash
sudo fragment-ads-update-geodata
```

این فرمان نیز checksum و categoryها را بررسی می‌کند، قبل از جایگزینی Xray را می‌آزماید و نسخهٔ قبلی geodata را پشتیبان می‌گیرد.

پشتیبان‌ها زیر `/etc/x-ui/backups/` با مجوز root-only نگهداری می‌شوند. برای بررسی وضعیت:

```bash
sudo systemctl status x-ui
sudo ls -l /etc/x-ui/backups
```

timer را هر زمان می‌توان غیرفعال کرد:

```bash
sudo systemctl disable --now fragment-ads-feed-update.timer
```

برای تنظیم فاصلهٔ دلخواه، مثلاً ۱۰ دقیقه، override سیستم‌دی را ویرایش کنید:

```bash
sudo systemctl edit fragment-ads-feed-update.timer
```

در ویرایشگر، تقویم پیش‌فرض را پاک و فاصلهٔ جدید را مشخص کنید؛ برای نمونه هر ۱۰ دقیقه:

```ini
[Timer]
OnCalendar=
OnCalendar=*-*-* *:0/10:00
AccuracySec=1s
```

بعد از ذخیره:

```bash
sudo systemctl daemon-reload
sudo systemctl restart fragment-ads-feed-update.timer
```

برای فعال‌کردن دوبارهٔ timer غیرفعال‌شده با فاصلهٔ پیش‌فرض پنج‌دقیقه‌ای، اجرا کنید:

```bash
sudo fragment-ads-enable-feed-timer
```

## آزمون محلی

آزمون‌ها فقط ساختار/قواعد و رفتار پایگاه داده را با دادهٔ آزمایشی بررسی می‌کنند و به سرور یا feed واقعی وصل نمی‌شوند. برای اجرای اختیاری اعتبارسنجی integration با Xray رسمی `v26.6.27`، مسیر executable و پوشه‌ای شامل `geoip.dat`, `geosite.dat`, `ads_geosite.dat`, `ads_geoip.dat` را در متغیرهای محیطی زیر قرار دهید؛ آزمون config ساخته‌شده از fixture را با `xray run -test` بررسی می‌کند:

```bash
export FRAGMENT_ADS_XRAY_BIN=/path/to/xray
export FRAGMENT_ADS_XRAY_DATA_DIR=/path/to/geodata
python3 -m unittest discover -s tests -v
bash -n bootstrap.sh install.sh scripts/update-feed.sh scripts/update-geodata.sh scripts/enable-feed-timer.sh
```
