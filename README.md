# Fragment Ads + Sanaei Feeds

این پروژه روی Ubuntu دارای `systemd`، مسیر تبلیغات Xray را از feedهای مستقل و قابل‌مدیریت می‌سازد و صفحهٔ **Feeds** را به منوی کناری Sanaei `v3.4.2` اضافه می‌کند. صفحه در همان پنل و پشت احراز هویت و CSRF خود Sanaei قرار دارد؛ سرویس وب یا درگاه مدیریتی جداگانه‌ای ایجاد نمی‌شود. این مخزن روی هیچ سرور زنده‌ای اجرا یا تغییری اعمال نکرده است.

## پاک‌سازی نصب ناقص و نصب مجدد

این پاک‌سازی فقط بعد از تأیید دقیق `REMOVE-SANAEI-AND-FEEDS` اجرا می‌شود. پیش از حذف، سرویس‌های `x-ui` و feed timer را متوقف می‌کند، از فایل‌های نصب‌شده در مسیرهای شناخته‌شده archive ریشه‌ای می‌سازد و checksum و محتوای archive را بررسی می‌کند. نسخهٔ پشتیبان در `/root/fragment-ads-recovery-<timestamp>-<pid>/` می‌ماند. اگر unit، مسیر، mount point یا فایل دارای تنظیمات ناشناخته باشد، پاک‌سازی متوقف می‌شود. این کار پایگاه داده، پیکربندی، کاربران و credentialهای Sanaei را از مسیر نصب حذف می‌کند؛ archive پشتیبان را نگه دارید.

```bash
(
  bootstrap="$(mktemp)" || exit 1
  trap 'rm -f "$bootstrap"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 \
    'https://raw.githubusercontent.com/ghobadimostafa313/Orhan-Splash-Configs/main/bootstrap.sh' \
    -o "$bootstrap" &&
    sudo bash "$bootstrap" --remove-installation
)
```

پس از پیام `Cleanup completed`، نصب تازه را در همان نشست SSH اجرا کنید. این فرمان URL feed نمی‌پرسد؛ catalog خالی می‌سازد، timer را غیرفعال نگه می‌دارد و صفحهٔ Feeds را به پنل Sanaei اضافه می‌کند.

```bash
(
  bootstrap="$(mktemp)" || exit 1
  trap 'rm -f "$bootstrap"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 \
    'https://raw.githubusercontent.com/ghobadimostafa313/Orhan-Splash-Configs/main/bootstrap.sh' \
    -o "$bootstrap" &&
    sudo bash "$bootstrap"
)
```

Bootstrap فقط Ubuntu با `systemd`، `x86_64` یا `ARM64` را می‌پذیرد. archive را از همین مخزن می‌گیرد و پیش از استخراج مسیرها و انواع فایل را بررسی می‌کند. ابزارهای build را از مخازن Ubuntu می‌گیرد و Sanaei `v3.4.2` را با Xray `v26.6.27` و patch نسخه‌پین‌شده می‌سازد؛ انتشار رسمی با SHA-256 منتشرشده در GitHub بررسی می‌شود. اگر build در فرمان نصب ناموفق باشد، نصب تازه ادامه پیدا نمی‌کند و archive مرحلهٔ پاک‌سازی قبلی دست‌نخورده می‌ماند. در نصب موفق، URL پنل، نام کاربری و گذرواژهٔ تصادفی یک‌بار در خروجی تعاملی چاپ می‌شوند و در `/etc/x-ui/panel-credentials.env` با مجوز root-only نگهداری می‌شوند. پس از ورود، گذرواژه را از تنظیمات پنل عوض کنید.

برای بازبینی backup پیش از هر بازیابی، مسیر چاپ‌شده را جایگزین کنید:

```bash
sudo sha256sum --check /root/fragment-ads-recovery-<timestamp>-<pid>/server-files.tar.sha256
sudo tar -tf /root/fragment-ads-recovery-<timestamp>-<pid>/server-files.tar
```

بازیابی فایل‌ها را فقط پس از بازبینی و توقف سرویس‌ها انجام دهید؛ استخراج روی مسیرهای جاری ممکن است نصب جدید را جایگزین کند.

## فعال‌کردن صفحهٔ Feeds در پنل موجود

در نصب تازه، bootstrap این build و نصب patch را انجام می‌دهد. برای نصب یا بازسازی patch روی Sanaei موجود، patch فقط برای Sanaei `v3.4.2` و commit ثابت‌شدهٔ upstream است. ساخت را روی Linux و معماری همسان با سرور انجام دهید؛ ابزارهای لازم Git، Go `1.26.4` یا جدیدتر، Node.js `22+`، npm `10+` و `build-essential` (شامل GCC و headerهای لازم برای CGO) هستند. چون مخزن Ubuntu ممکن است npm قدیمی‌تری از Node.js نصب کند، bootstrap نسخهٔ سازگار `npm@10` را از npm registry نصب و بررسی می‌کند. اجرای مستقیم build با npm قدیمی‌تر از 10 متوقف می‌شود. دستور upstream برای تولید API به TypeScript stripping داخلی Node وابسته است که ممکن است در Node توزیع‌شدهٔ Ubuntu غیرفعال باشد؛ build به‌طور کنترل‌شده از TypeScript compiler موجود در dependencyهای Sanaei برای بارگذاری فایل‌های `.ts` استفاده می‌کند. این سازگاری فقط برای دستور ثابت‌شدهٔ Sanaei `v3.4.2` اعمال می‌شود و اگر دستور upstream تغییر کند، build به‌جای ادامه با تنظیمات نامعتبر متوقف می‌شود. اسکریپت tag و commit را کنترل می‌کند، patch را روی همان نسخه اعمال می‌کند و binary بومی می‌سازد:

```bash
git clone https://github.com/ghobadimostafa313/Orhan-Splash-Configs.git
cd Orhan-Splash-Configs
bash scripts/build-panel.sh
```

فایل `build/patched-x-ui` را با روشی امن به همان مسیر مخزن روی سرور منتقل کنید؛ سپس روی سرور اجرا کنید:

```bash
sudo bash scripts/install-panel-patch.sh
```

نصب‌کننده فقط binary root-owned در مسیر `/usr/local/x-ui/x-ui` را جایگزین می‌کند، سرویس را در صورت فعال‌بودن دوباره راه می‌اندازد و قبل از تغییر، backup با مجوز `0600` در `/etc/x-ui/backups/` می‌سازد. اگر patch به نسخهٔ دیگری برخورد کند یا سرویس پس از جایگزینی بالا نیاید، نصب متوقف یا binary قبلی بازیابی می‌شود. اگر Sanaei پیش از patch غیرفعال بوده، غیرفعال می‌ماند. بازگردانی دستی نمونه:

```bash
sudo install -o root -g root -m 0755 \
  /etc/x-ui/backups/x-ui-before-feeds-<timestamp>-<pid>.bin \
  /usr/local/x-ui/x-ui
sudo systemctl restart x-ui
```

Sanaei self-updater ممکن است تغییرات binary را با نسخهٔ رسمی جایگزین کند؛ در این صورت صفحهٔ Feeds از بین می‌رود تا patch دوباره ساخته و نصب شود. اسکریپت عمداً نسخهٔ دیگری را patch نمی‌کند. پنل را پشت HTTPS و/یا VPN یا دسترسی شبکهٔ محدودشده نگه دارید؛ از انتشار پنل بدون TLS روی اینترنت عمومی خودداری کنید. Feed manager از همان کنترل دسترسی پنل استفاده می‌کند و هیچ API برای اجرای shell command دلخواه ندارد.

## مدیریت feedها

در سایدبار Sanaei گزینهٔ **Feeds** را باز کنید. اگر catalog خالی باشد، timer غیرفعال می‌ماند و صفحه دکمهٔ افزودن feed را نشان می‌دهد. پس از ثبت و اعتبارسنجی حداقل یک feed، همگام‌سازی یا زمان‌بندی را از صفحه فعال کنید. داشبورد وضعیت سرویس و Xray، وضعیت timer، زمان آخرین/بعدی همگام‌سازی و رویدادهای اخیر را نشان می‌دهد. از همین صفحه می‌توانید:

- feed جدید اضافه کنید، URL یک feed مشخص را با ورود دوباره جایگزین کنید یا همان feed را حذف کنید؛ هر تغییر destructive تأیید می‌خواهد.
- فهرست را با شناسهٔ پایدار و میزبان redacted ببینید. URL ذخیره‌شده هیچ‌گاه در صفحه یا پاسخ API نمایش داده نمی‌شود.
- همگام‌سازی را دستی اجرا و فاصلهٔ زمان‌بندی را بر حسب دقیقه تنظیم کنید.
- backupهای مدیریت feed را ببینید و پس از تأیید، یک نسخه را بازگردانی کنید.

URL فقط در body درخواست محافظت‌شدهٔ پنل فرستاده و در فایل root-only `/etc/x-ui/ads-feeds.json` نگهداری می‌شود؛ URL در آرگومان process، فهرست feedها، رویدادها و خطاهای UI قرار نمی‌گیرد. نصب هیچ URLی درخواست نمی‌کند. از URL واقعی یا tokenدار در issue، screenshot یا commit استفاده نکنید.

برای همگام‌سازی دستی از ترمینال سرور نیز:

```bash
sudo fragment-ads-update-feed
```

در پایان همگام‌سازی، feedها اعتبارسنجی می‌شوند، config candidate با Xray آزمایش می‌شود و به‌روزرسانی با قفل و backup انجام می‌گیرد. خطا، config فعال قبلی را حفظ می‌کند. سرویس Xray/Sanaei مدیریت‌شده همان سرویس موجود است؛ manager سرویس وب جداگانه‌ای راه‌اندازی نمی‌کند.

## Feed و محدودیت پروتکل

تعداد feedها و تعداد outboundهای پشتیبانی‌شده در هر feed محدود به پنج نیست. هر feed می‌تواند JSON آرایه‌ای از outboundها یا یک شیء با `outbounds` داشته باشد. فرمت ویژهٔ آرایه‌ای از Xray configهای کامل نیز فقط از outboundهای whitelistشده استخراج می‌شود؛ سایر بخش‌های config دلخواه ادغام نمی‌شوند.

پروتکل‌های proxy پشتیبانی‌شده: `vless`، `vmess` (فقط `alterId: 0`)، `trojan`، `shadowsocks`، `socks` نسخهٔ 5 و `http`. برای VLESS/VMess/Trojan، transportهای `tcp`، `ws` و `grpc` با securityهای `none`، `tls` یا `reality` در فیلدهای مجاز پذیرفته می‌شوند؛ Shadowsocks محدود به cipherهای allowlist شده است. هر outbound باید شکل و credentialهای معتبر و قابل‌نمایش در schema پشتیبانی‌شده داشته باشد. Feedهای دلخواه شامل routing، inbound، policy یا هر گزینهٔ عمومی Xray پشتیبانی نمی‌شوند؛ outboundهای `freedom`/`blackhole` ورودی، dependency دلخواه، پروتکل ناشناخته یا فیلدهای اضافی رد می‌شوند. فقط feed معتبر در config نهایی قرار می‌گیرد.

ترافیک تبلیغات به balancer feedها هدایت می‌شود؛ مسیر مستقیم پیش‌فرض و قواعد محافظتی موجود حفظ می‌شوند. داده‌های social/Telegram و سایر قواعد Sanaei، Xray یا geodata به‌روزرسانی مستقل دارند و تغییرات این ابزار ادعای مسدودسازی همهٔ تبلیغات یا سازگاری با هر config عمومی Xray را ندارد.

## زمان‌بندی و rollback

زمان‌بندی از timer موجود systemd استفاده می‌کند (cron-equivalent)، نه یک cron entry جدید. مقدار اولیه ۵ دقیقه است؛ صفحهٔ Feeds مقدار صحیحی بین ۱ تا ۱۴۴۰ دقیقه می‌پذیرد و وضعیت و اجرای بعدی را نشان می‌دهد. شروع اولین بازه از زمان فعال‌سازی timer محاسبه می‌شود و بررسی اجرای بعدی تا پنج ثانیه برای گذر از تأخیر systemd تلاش می‌کند. catalog خالی یا حذف آخرین feed، timer را غیرفعال می‌کند. همگام‌سازی دستی و زمان‌بندی‌شده از قفل مشترک استفاده می‌کنند تا هم‌زمان اجرا نشوند.

Backupهای feed زیر `/etc/x-ui/backups/` با مجوز root-only نگهداری می‌شوند. Restore در UI نیازمند تأیید است و اگر sync یا reload ناموفق شود، catalog قبلی بازیابی می‌شود. backup binary پنل از backupهای feed جداست و برای rollback patch به‌کار می‌رود. برای بررسی دستی:

```bash
sudo systemctl status x-ui
sudo systemctl status fragment-ads-feed-update.timer
sudo systemctl list-timers fragment-ads-feed-update.timer
sudo ls -ld /etc/x-ui/backups
```

برای متوقف‌کردن زمان‌بندی:

```bash
sudo systemctl disable --now fragment-ads-feed-update.timer
```

## فونت و مجوزها

فونت‌های متغیر **Gabarito** برای لاتین و **Vazirmatn** برای فارسی/عربی در کل UI پنل اعمال می‌شوند. فایل‌های فونت و متن کامل OFL آن‌ها در `assets/fonts/` قرار دارد؛ نسخه‌های upstream و SHA-256 در همان پوشه ثبت شده‌اند. patch منبع Sanaei `v3.4.2` را تغییر می‌دهد؛ مجوز upstream در `licenses/GPL-3.0.txt` موجود است.

## آزمون‌های محلی

آزمون‌ها از fixture استفاده می‌کنند و به feed یا سرور واقعی وصل نمی‌شوند:

```bash
python3 -m unittest discover -s tests -v
bash -n bootstrap.sh install.sh scripts/update-feed.sh \
  scripts/update-geodata.sh scripts/enable-feed-timer.sh \
  scripts/build-panel.sh scripts/install-panel-patch.sh
```

برای آزمون یکپارچگی اختیاری با Xray رسمی، متغیرهای `FRAGMENT_ADS_XRAY_BIN` و `FRAGMENT_ADS_XRAY_DATA_DIR` را به executable و پوشهٔ geodata آزمایشی تنظیم کنید. آزمون build رابط کامل در Linux انجام می‌شود:

```bash
bash scripts/build-panel.sh
```
