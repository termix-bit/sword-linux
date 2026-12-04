"""Persian (فارسی) translations.

Keys are English UI source strings (plus a few legacy semantic keys kept for
compatibility). Persian is stored in logical/natural order: NEVER reverse a string,
because reversing breaks Persian letter joining. RTL shaping is the terminal's job.

Missing keys fall back to the English source in ``core.i18n.t``. Templates use
``{name}`` placeholders; ``core.i18n`` matches rendered English templates back to
these entries so dynamic messages are translated too.
"""

# Legacy semantic keys from the original i18n module (now correctly ordered).
FA = {
    "main_menu": "منوی اصلی",
    "network": "ابزارهای شبکه",
    "web": "ابزارهای وب",
    "osint": "جمعآوری اطلاعات",
    "wireless": "ابزارهای بیسیم",
    "crypto": "رمزنگاری",
    "forensics": "تحلیل فایل",
    "custom": "اسکریپتهای سفارشی",
    "settings": "تنظیمات",
    "view_logs": "مشاهده ی لاگها",
    "clear_logs": "پاک کردن لاگها",
    "exit": "خروج",
    "choose": "انتخاب کنید: ",
    "settings_menu": "تنظیمات",
    "change_lang": "تغییر زبان",
    "change_theme": "تغییر تم رنگی",
    "toggle_anim": "روشن/خاموش کردن انیمیشن",
    "back": "بازگشت به منوی قبل",
    "lang_set": "زبان با موفقیت تغییر کرد.",

    # Language names
    "English": "انگلیسی",
    "Persian (فارسی)": "فارسی",

    # Main menu / headings
    "MAIN MENU": "منوی اصلی",
    "SELECT AN OPTION": "یک گزینه را انتخاب کنید",
    "Network Tools": "ابزارهای شبکه",
    "Web Tools": "ابزارهای وب",
    "OSINT Tools": "ابزارهای جمعآوری اطلاعات",
    "Wireless Tools": "ابزارهای بیسیم",
    "Crypto Tools": "ابزارهای رمزنگاری",
    "Forensics Tools": "ابزارهای تحلیل فایل",
    "Custom Tools": "ابزارهای سفارشی",
    "Custom Tools (Plugins)": "ابزارهای سفارشی (افزونهها)",
    "Reports": "گزارشها",
    "Settings": "تنظیمات",
    "System Inspection": "بازرسی سیستم",
    "Exit": "خروج",
    "Back": "بازگشت",
    "Back to Main Menu": "بازگشت به منوی اصلی",
    "➤ Choose:": "➤ انتخاب کنید:",
    "Choose:": "انتخاب کنید:",
    "Press Enter...": "برای ادامه Enter را فشار دهید...",
    "Press Enter to continue...": "برای ادامه Enter را فشار دهید...",
    "Wrong choice. Press Enter...": "انتخاب نادرست است. Enter را فشار دهید...",
    "Goodbye.": "خداحافظ.",
    "Input closed - exiting.": "ورودی بسته شد - در حال خروج.",
    "Interrupted - returning to the main menu.": "متوقف شد - بازگشت به منوی اصلی.",
    "Interrupted - returning to the menu.": "متوقف شد - بازگشت به منو.",
    "Continue?": "ادامه میدهید؟",
    "Continue? (y/n):": "ادامه میدهید؟ (ب/خ):",
    "Cancelled.": "لغو شد.",
    "Saved.": "ذخیره شد.",
    "Deleted.": "حذف شد.",
    "Removed.": "حذف شد.",
    "Sword environment check": "بررسی محیط Sword",
    "External tools:": "ابزارهای خارجی:",
    "Running as root (--allow-root): every command runs as root; per-command sudo prompts are bypassed.":
        "در حال اجرا بهعنوان root (--allow-root): تمام دستورات بهعنوان root اجرا میشوند و درخواستهای sudo برای تک تک دستورات غیرفعالاند.",

    # Module menu titles
    "NETWORK TOOLS": "ابزارهای شبکه",
    "WEB TOOLS": "ابزارهای وب",
    "OSINT TOOLS": "ابزارهای جمعآوری اطلاعات",
    "WIRELESS TOOLS": "ابزارهای بیسیم",
    "CRYPTO TOOLS": "ابزارهای رمزنگاری",
    "FORENSICS TOOLS": "ابزارهای تحلیل فایل",
    "CUSTOM TOOLS (Plugins)": "ابزارهای سفارشی (افزونهها)",
    "SAVED REPORTS": "گزارشهای ذخیره شده",
    "SETTINGS & PRESETS": "تنظیمات و تنظیمات از پیش تعیین شده",
    "SYSTEM INSPECTION": "بازرسی سیستم",
    "SCAN PROFILES (nmap)": "نمایههای اسکن (nmap)",
    "TRUSTED NETWORKS": "شبکههای مورد اعتماد",
    "KISMET (optional)": "Kismet (اختیاری)",

    # Network module
    "My IP": "IP من",
    "Fetching your IP address...": "در حال دریافت آدرس IP شما...",
    "Port:": "پورت:",
    "Domain:": "دامین:",
    "Domain or IP:": "دامین یا IP:",
    "IP address:": "آدرس IP:",
    "IP or hostname:": "IP یا نام میزبان:",
    "IP or domain:": "IP یا دامین:",
    "Domain or URL:": "دامین یا URL:",
    "Domain (e.g. example.com):": "دامین (مثلاً example.com):",
    "Target URL:": "URL هدف:",
    "Target IP:": "IP هدف:",
    "Enter target URL:": "URL هدف را وارد کنید:",
    "Timing 0-5 [3]:": "زمانبندی ۰-۵ [۳]:",
    "TCP port [443]:": "پورت TCP [۴۴۳]:",
    "Ports (fast, top100, top1000, all, or e.g. 22,80,8000-8100) [top1000]:":
        "پورتها (fast، top100، top1000، all یا مثلاً 22,80,8000-8100) [top1000]:",
    "Network (e.g. 192.168.1.0/24):": "شبکه (مثلاً 192.168.1.0/24):",
    "Enter subnet (e.g. 192.168.1.0/24) or press Enter for auto-detect:":
        "زیرشبکه را وارد کنید (مثلاً 192.168.1.0/24) یا برای تشخیص خودکار Enter بفشارید:",
    "Enter subnet manually (e.g. 192.168.1.0/24):": "زیرشبکه را بهصورت دستی وارد کنید (مثلاً 192.168.1.0/24):",
    "Host to test against [example.com]:": "میزبان برای آزمایش [example.com]:",
    "Scan that many addresses?": "این تعداد آدرس اسکن شود؟",
    "Sends one ping to your gateway, one DNS query and one TCP connection to {host}:{port}. Nothing is changed.":
        "یک ping به دروازه، یک درخواست DNS و یک اتصال TCP به {host}:{port} ارسال میشود. هیچ تغییری ایجاد نمیشود.",
    "Quick Network Scan": "اسکن سریع شبکه",
    "Quick Local Network Scan": "اسکن سریع شبکه محلی",
    "Deep Scan All Nearby Devices": "اسکن عمیق تمام دستگاههای اطراف",
    "Scanning {subnet}...": "در حال اسکن {subnet}...",
    "Your subnet: {subnet}": "زیرشبکه شما: {subnet}",
    "Your subnet is {subnet}. Scanning with nmap...": "زیرشبکه شما {subnet} است. اسکن با nmap...",
    "{subnet} is very large. Continue?": "{subnet} خیلی Large است. ادامه میدهید؟",
    "{subnet} is very large. Scan it anyway?": "{subnet} خیلی بزرگ است. با این وجود اسکن شود؟",
    "{subnet} contains {size} addresses.": "{subnet} شامل {size} آدرس است.",
    "Could not determine your subnet.": "زیرشبکه شما مشخص نشد.",
    "No networks found.": "هیچ شبکهای یافت نشد.",
    "No networks found. Make sure Wi-Fi/GPS is ON.": "هیچ شبکهای یافت نشد. مطمئن شوید Wi-Fi/GPS روشن است.",
    "Scanning nearby Wi-Fi networks...": "در حال اسکن شبکههای Wi-Fi اطراف...",
    "Scanning connected local network...": "در حال اسکن شبکه محلی متصل...",
    "Profile name:": "نام نمایه:",
    "Description (optional):": "توضیحات (اختیاری):",
    "No such custom profile.": "چنین نمایه سفارشیای وجود ندارد.",
    "Network Interfaces": "رابطهای شبکه",
    "Network Interfaces & Routes": "رابطها و مسیرهای شبکه",
    "Connectivity Diagnostics (route, gateway, DNS, TCP)": "تشخیص اتصال (مسیر، دروازه، DNS، TCP)",
    "Scan Profiles (built-in & custom)": "نمایههای اسکن ( داخلی و سفارشی)",

    # Web / OSINT
    "Full Website Audit": "بررسی کامل وبسایت",
    "Full Website Audit (5-step scan)": "بررسی کامل وبسایت (اسکن ۵ مرحلهای)",
    "SSL/TLS Check": "بررسی SSL/TLS",
    "Checking SSL for {hostname}...": "در حال بررسی SSL برای {hostname}...",
    "The SSL check connects directly; the configured proxy is not used for it.":
        "بررسی SSL مستقیم متصل میشود؛ از پروکسی تنظیم شده برای آن استفاده نمیشود.",
    "OSINT Profile": "نمایه OSINT",
    "OSINT Profile (Username/IP)": "نمایه OSINT (نام کاربری/IP)",
    "Enter IP or Username:": "IP یا نام کاربری را وارد کنید:",
    "IP Info fetched.": "اطلاعات IP دریافت شد.",
    "Not a public address; nothing was sent to any service.": "آدرس عمومی نیست؛ هیچ چیزی به هیچ سرویسی ارسال نشد.",
    "Sending {ip} to a public geolocation service over HTTPS...": "در حال ارسال {ip} به سرویس مکانیابی عمومی از طریق HTTPS...",
    "Your browser will open haveibeenpwned.com; the address is part of that URL.":
        "مرورگر شما haveibeenpwned.com را باز میکند؛ آدرس بخشی از آن URL است.",
    "Email Breach Check": "بررسی نشت ایمیل",
    "Email:": "ایمیل:",
    "IP Geolocation": "مکانیابی IP",
    "Redirects are never followed automatically; run the scan again on that URL if you trust it.":
        "تغییر مسیرها بهصورت خودکار دنبال نمیشوند؛ اگر به آن URL اعتماد دارید اسکن را دوباره اجرا کنید.",
    "The server redirects to: {target}": "سرور به این آدرس هدایت میشود: {target}",
    "Possible match on {name}": "تطابق احتمالی در {name}",
    "[-] Not found on {name}": "[-] یافت نشد در {name}",
    "Fetching IP Geolocation...": "در حال دریافت مکانیابی IP...",
    "Checking social media (redirects are not followed; results are unverified hints)...":
        "در حال بررسی شبکههای اجتماعی (تغییر مسیرها دنبال نمیشوند؛ نتایج تنها سرنخهای تأیید نشدهاند)...",

    # Crypto / forensics / custom
    "Base64 Encode": "کدگذاری Base64",
    "Base64 Decode": "کدگیری Base64",
    "Enter Base64:": "Base64 را وارد کنید:",
    "Enter text:": "متن را وارد کنید:",
    "ROT13 Cipher": "رمز ROT13",
    "XOR Cipher": "رمز XOR",
    "Enter key (integer 0-255):": "کلید را وارد کنید (عدد صحیح ۰-۲۵۵):",
    "Key must be an integer between 0 and 255!": "کلید باید عدد صحیحی بین ۰ و ۲۵۵ باشد!",
    "Invalid Base64 string!": "رشته Base64 نامعتبر است!",
    "Hash Generator (MD5, SHA1, SHA256)": "تولیدکننده هش (MD5، SHA1، SHA256)",
    "Hex Dump (xxd - first 320 bytes)": "نمایش هگز (xxd - نخستین ۳۲۰ بایت)",
    "Extract Strings (strings)": "استخراج رشتهها (strings)",
    "Identify File Type (file)": "شناسایی نوع فایل (file)",
    "File Validation (size, type, SHA-256)": "اعتبارسنجی فایل (اندازه، نوع، SHA-256)",
    "Enter full path to file:": "مسیر کامل فایل را وارد کنید:",
    "Invalid file: {error}": "فایل نامعتبر: {error}",
    "Invalid plugin path!": "مسیر افزونه نامعتبر است!",
    "Script interrupted.": "اسکریپت متوقف شد.",
    "Executing {script_name}...": "در حال اجرای {script_name}...",
    "Error executing script: {output}": "خطا در اجرای اسکریپت: {output}",
    "Script exited with code {returncode}": "اسکریپت با کد {returncode} خارج شد",
    "Script timed out ({timeout} seconds).": "زمان اجرای اسکریپت به سر رسید ({timeout} ثانیه).",
    "Run '{script_name}' with your user permissions?": "اسکریپت «{script_name}» با مجوزهای کاربری شما اجرا شود؟",
    "Run without elevated privileges instead (reduced functionality)?": "بهجای آن بدون مجوز بالا اجرا شود (قابلیت محدودتر)؟",
    "This operation needs elevated privileges (root).": "این عملیات به مجوز بالا (root) نیاز دارد.",
    "Sword keeps running as your normal user; sudo (not Sword) asks for your password.":
        "Sword بهعنوان کاربر عادی شما اجرا میماند؛ sudo (نه Sword) رمز عبور شما را میخواهد.",
    "Only this command will be run through sudo: {command}": "تنها این دستور از طریق sudo اجرا میشود: {command}",

    # Wireless
    "Scan Nearby Wi-Fi Networks": "اسکن شبکههای Wi-Fi اطراف",
    "Current Connection Info": "اطلاعات اتصال فعلی",
    "Scan Local Network Devices (nmap)": "اسکن دستگاههای شبکه محلی (nmap)",
    "Interfaces & Hardware Capabilities": "رابطها و قابلیتهای سختافزاری",
    "Security Assessment (rogue AP / evil twin indicators)": "ارزیابی امنیتی (شاخصهای AP جعلی / دوقلو)",
    "Trusted Networks (your approved baseline)": "شبکههای مورد اعتماد (پایه تأیید شده شما)",
    "Watch Mode (repeated observation)": "حالت نظارت (مشاهده مکرر)",
    "Kismet (optional passive monitoring)": "Kismet (نظارت غیرفعال اختیاری)",
    "Bluetooth (adapter, devices, diagnostics)": "بلوتوث (آداپتور، دستگاهها، تشخیص)",
    "Fetching current Wi-Fi connection info...": "در حال دریافت اطلاعات اتصال Wi-Fi فعلی...",
    "Available Networks:": "شبکههای موجود:",
    "SELECT TARGET WI-FI": "انتخاب Wi-Fi هدف",
    "List trusted networks": "فهرست شبکههای مورد اعتماد",
    "Trust the network I am connected to": "اعتماد به شبکهای که به آن متصلید",
    "Trust an access point from a scan": "اعتماد به نقطه دسترسی از اسکن",
    "Remove a network / access point": "حذف شبکه / نقطه دسترسی",
    "Clear observation history": "پاک کردن تاریخچه مشاهده",
    "SSID to remove (exact):": "SSID برای حذف (دقیق):",
    "BSSID to remove (Enter = the whole network):": "BSSID برای حذف (Enter = کل شبکه):",
    "Number to trust (0 = cancel):": "شماره برای اعتماد (۰ = لغو):",
    "No named networks found.": "هیچ شبکه نامداری یافت نشد.",
    "Nothing matched.": "هیچ موردی مطابقت نداشت.",
    "History cleared.": "تاریخچه پاک شد.",
    "There was no history.": "تاریخچهای وجود نداشت.",
    "You are not connected to a Wi-Fi network (or the SSID is hidden).":
        "شما به هیچ شبکه Wi-Fi متصل نیستید (یا SSID پنهان است).",
    "Add this access point to your trusted list?": "این نقطه دسترسی به فهرست مورد اعتماد اضافه شود؟",
    "Only approve an access point that you know belongs to the network you intend to protect.":
        "تنها نقطه دسترسیای را تأیید کنید که میدانید متعلق به شبکهای است که میخواهید محافظت کنید.",
    "This network is OPEN. Trusting it only lets Sword detect impostors; it does not make the network safe.":
        "این شبکه باز است. اعتماد به آن تنها به Sword اجاره میدهد جعلکنندهها را تشخیص دهد؛ شبکه را ایمن نمیکند.",
    "No trusted networks yet. Add the networks you own so Sword can detect impostors.":
        "هنوز شبکه مورد اعتمادی وجود ندارد. شبکههای متعلق به خود را اضافه کنید تا Sword جعلکنندهها را تشخیص دهد.",
    "Forget the remembered connection and BSSID observations?": "اتصال بهخاطرسپرده و مشاهدات BSSID فراموش شوند؟",
    "Watch mode repeats the normal Wi-Fi scan and reports changes (new/missing BSSIDs, security or channel changes, new indicators). It does not capture frames; for passive monitor-mode capture use Kismet.":
        "حالت نظارت اسکن معمولی Wi-Fi را تکرار میکند و تغییرات را گزارش میدهد (BSSIDهای جدید/گمشده، تغییر امنیت یا کانال، شاخصهای جدید). فریمها را ضبط نمیکند؛ برای ضبط غیرفعال از Kismet استفاده کنید.",
    "Watching... press Ctrl+C to stop.": "در حال نظارت... برای توقف Ctrl+C را فشار دهید.",
    "Seconds between scans [30]": "ثانیه بین اسکنها [۳۰]",
    "Number of scans [10]": "تعداد اسکنها [۱۰]",
    "How to set up passive monitoring with Kismet": "نحوه راهاندازی نظارت غیرفعال با Kismet",
    "Import a Kismet log (.kismet) and analyse it (experimental)": "وارد کردن لاگ Kismet (.kismet) و تحلیل آن (تجربی)",
    "Path to the .kismet file:": "مسیر فایل .kismet:",
    "The log contains no Wi-Fi access points.": "این لاگ هیچ نقطه دسترسی Wi-Fiای ندارد.",
    "Kismet is not installed.": "Kismet نصب نشده است.",
    "Sword never switches an interface into monitor/AP mode or changes radio state.":
        "Sword هرگز رابط را به حالت monitor/AP تغییر نمیدهد و وضعیت رادیو را عوض نمیکند.",
    "Scanning needs no root when NetworkManager (nmcli) is used; with iw only, cached results are shown.":
        "هنگام استفاده از NetworkManager (nmcli) اسکن به root نیازی ندارد؛ با iw تنها نتایج ذخیره شده نمایش داده میشوند.",

    # System inspection
    "Listening Sockets & Owning Processes": "سوکتهای در حال گوش دادن و فرایندهای مالک",
    "Top Processes (memory)": "پرمصرفترین فرایندها (حافظه)",
    "Quick Hardening Check": "بررسی سریع سختسازی",
    "Read-only inspection of this host; no root required (some details need it and are marked).":
        "بازرسی فقطخواندنی از این میزبان؛ به root نیازی نیست (برخی جزئیات به آن نیاز دارند و علامتگذاری شدهاند).",
    "systemd is not running here (no systemctl, or this is a container/non-systemd system).":
        "systemd در اینجا اجرا نیست (systemctl وجود ندارد یا این یک کانتینر/سیستم بدون systemd است).",
    "No network interface information available (is 'ip' from iproute2 installed?)":
        "اطلاعات رابط شبکهای موجود نیست (آیا ip از بسته iproute2 نصب است؟)",

    # Settings
    "Change Language ({language})": "تغییر زبان ({language})",
    "Animations        {lever}": "انیمیشنها        {lever}",
    "Set Proxy/VPN (Current: {status})": "تنظیم پروکسی/VPN (فعلی: {status})",
    "Update Sword (Check GitHub)": "بهروزرسانی Sword (بررسی GitHub)",
    "Reset to Defaults": "بازنشانی به مقادیر پیشفرض",
    "--- PRESETS & PROFILES ---": "--- تنظیمات از پیش تعیین شده و نمایهها ---",
    "--- MORE PREFERENCES ---": "--- ترجیحات بیشتر ---",
    "Color Theme ({theme})": "تم رنگی ({theme})",
    "Logging Level ({level}) / View / Clear": "سطح لاگ ({level}) / مشاهده / پاک کردن",
    "Advanced (timeouts, output limit)": "پیشرفته (زمانبندیها، محدودیت خروجی)",
    "Platform & Tool Status": "وضعیت بستر و ابزارها",
    "Advanced (press Enter to keep the current value)": "پیشرفته (برای حفظ مقدار فعلی Enter بفشارید)",
    "Command timeout, seconds": "زمان انتظار دستور، ثانیه",
    "Max captured output per command, KB": "حداکثر خروجی ذخیره شده برای هر دستور، کیلوبایت",
    "Seconds to wait for the browser to load a report": "ثانیههای انتظار برای بارگذاری گزارش توسط مرورگر",
    "Color themes": "تمهای رنگی",
    "Logging level (logs never contain credentials)": "سطح لاگ (لاگها هرگز حاوی اعتبارنامهها نیستند)",
    "Choose: ": "انتخاب کنید: ",
    "(current)": "(فعلی)",
    "Set": "تنظیم شده",
    "Not Set": "تنظیم نشده",
    "Languages:": "زبانها:",
    "Set to {language}": "تنظیم شد به {language}",
    "Settings reset to defaults.": "تنظیمات به مقادیر پیشفرض بازنشانی شد.",
    "Checking for updates...": "در حال بررسی بهروزرسانی...",
    "Sword is up to date!": "Sword بهروز است!",
    "Pull the update now (fast-forward only)?": "بهروزرسانی اکنون کشیده شود (فقط fast-forward)؟",
    "Set Proxy (e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080)":
        "تنظیم پروکسی (مثلاً http://127.0.0.1:8080 یا socks5://127.0.0.1:1080)",
    "Leave empty to disable proxy.": "برای غیرفعال کردن پروکسی آن را خالی بگذارید.",
    "Current: {proxy}": "فعلی: {proxy}",
    "New Proxy URL:": "URL پروکسی جدید:",
    "Invalid proxy: {error}": "پروکسی نامعتبر: {error}",
    "Proxy set to: {proxy}": "پروکسی تنظیم شد به: {proxy}",
    "Proxy disabled.": "پروکسی غیرفعال شد.",
    "SOCKS proxies work with curl and many tools, but not with Sword's built-in HTTP features (geolocation, social checks): those will refuse to run rather than bypass the proxy.":
        "پروکسیهای SOCKS با curl و بسیاری از ابزارها کار میکنند، نه با قابلیتهای داخلی HTTP Sword (مکانیابی، بررسیهای اجتماعی): اینها بهجای دور زدن پروکسی اجرا نمیشوند.",
    "Direct TLS checks (Web > SSL/TLS Check) do not use the proxy.":
        "بررسیهای مستقیم TLS (وب > بررسی SSL/TLS) از پروکسی استفاده نمیکنند.",
    "Removed {count} log file(s).": "{count} فایل لاگ حذف شد.",
    "Invalid input: {error}": "ورودی نامعتبر: {error}",
    "Error: {error}": "خطا: {error}",
    "Not available: {reason}": "در دسترس نیست: {reason}",
    "Install it with: {hint}": "نصب کنید با: {hint}",
    "Command timed out after {seconds} seconds": "دستور پس از {seconds} ثانیه زماندار شد",
    "Command failed (exit code: {code})": "دستور ناموفق بود (کد خروج: {code})",
    "Output was truncated (adjust the limit in Settings > Advanced).":
        "خروجی کوتاه شد (محدودیت را در تنظیمات > پیشرفته تغییر دهید).",

    # Reports
    "No reports to delete.": "گزارشی برای حذف وجود ندارد.",
    "Run a scan from any module to generate a report.": "برای ایجاد گزارش، اسکنی از هر ماژول اجرا کنید.",
    "All reports (JSON & HTML) deleted.": "همه گزارشها (JSON و HTML) حذف شدند.",
    "Open this link manually:": "این پیوند را بهصورت دستی باز کنید:",
    "HTML Report opened!": "گزارش HTML باز شد!",
    "Opened in your browser.": "در مرورگر شما باز شد.",
    "Generating HTML and opening in browser...": "در حال تولید HTML و باز کردن در مرورگر...",
    "Could not open a browser: {message}": "نمیتوان مرورگری باز کرد: {message}",
    "Error reading report: {error}": "خطا در خواندن گزارش: {error}",
    "Refusing to delete: {error}": "از حذف خودداری شد: {error}",
    "Delete '{name}'? (y/n):": "«{name}» حذف شود؟ (ب/خ):",
    "Report '{name}' deleted.": "گزارش «{name}» حذف شد.",
    "Report saved: {filename}": "گزارش ذخیره شد: {filename}",
    "Viewing: {name}": "در حال مشاهده: {name}",

    # Boundary / authorization notices
    "Use these tools only on systems and networks you own or are explicitly authorized to test.":
        "از این ابزارها تنها بر روی سیستمها و شبکههایی استفاده کنید که متعلق به شماست یا صراحتاً اجازه آزمایش آنها را دارید.",
    "I am authorized to test this target. Continue?": "من اجازه آزمایش این هدف را دارم. ادامه میدهید؟",
    "'{target}' may be a public system.": "«{target}» ممکن است یک سیستم عمومی باشد.",
    "'{host}' is not a private address.": "«{host}» یک آدرس خصوصی نیست.",
    "This test sends attack-style traffic. Only run it against sites you own or have written permission to test.":
        "این آزمایش ترافیکی به شکل حمله ارسال میکند. تنها بر سایتهایی اجرا کنید که متعلق به شماست یا مجوز کتبی دارید.",
    "Android requires the following for Wi-Fi scanning to work:": "اندروید برای کار کردن اسکن Wi-Fi موارد زیر را نیاز دارد:",
    "1. GPS / Location must be TURNED ON.": "۱. حتماً GPS / مکان روشن باشد.",
    "2. 'Termux:API' app must have LOCATION permission.": "۲. برنامه «Termux:API» باید مجوز مکان داشته باشد.",
    "3. The 'Termux:API' app must be installed from F-Droid.": "۳. برنامه «Termux:API» باید از F-Droid نصب شده باشد.",
    "If you see 'Hidden' or 'Unknown', check the above settings.": "اگر «Hidden» یا «Unknown» میبینید، تنظیمات بالا را بررسی کنید.",
    "Unexpected output from Termux API.": "خروجی غیرمنتظرهای از Termux API دریافت شد.",
    "IMPORTANT: Android Privacy Restrictions": "مهم: محدودیتهای حریم خصوصی اندروید",
    "Make sure GPS/Location is ON.": "مطمئن شوید GPS/مکان روشن است.",
    "Make sure GPS/Location is ON and try again.": "مطمئن شوید GPS/مکان روشن است و دوباره تلاش کنید.",
    "Monitor Mode requires ROOT.": "حالت Monitor نیاز به ROOT دارد.",
    "Deauth Attack requires Monitor Mode and ROOT.": "حمله Deauth نیاز به حالت Monitor و ROOT دارد.",
    "'xxd' is not installed; using built-in hex dump.": "«xxd» نصب نشده است؛ از نمایش هگز داخلی استفاده میشود.",
    "'strings' is not installed; using built-in extractor.": "«strings» نصب نشده است؛ از استخراجکننده داخلی استفاده میشود.",
    "'file' is not installed; using built-in signature check.": "«file» نصب نشده است؛ از بررسی امضای داخلی استفاده میشود.",

    # Generic templates
    "Note: {note}": "توجه: {note}",
    "Invalid choice.": "انتخاب نادرست است.",
    "Running: {command}": "در حال اجرا: {command}",

    # Startup, help and runtime templates (see main.py / core/menu.py / core/ui.py)
    "Security Framework": "چارچوب امنیتی",
    "Linux Security Framework": "چارچوب امنیتی لینوکس",
    "Termux Security Framework": "چارچوب امنیتی Termux",
    "Loading": "در حال بارگذاری",
    "Loading {module}": "در حال بارگذاری {module}",
    "Starting Sword": "در حال راهاندازی Sword",
    "Y/n": "ب/خ",
    "y/N": "ب/خ",
    "Sword needs Python {need} or newer (found {found}).": "Sword به پایتون {need} یا بالاتر نیاز دارد (یافت شده: {found}).",
    "Sword cannot run here: {error}": "Sword نمیتواند در اینجا اجرا شود: {error}",
    "Unexpected error in {module}: {error}": "خطای غیرمنتظره در {module}: {error}",
    "{count} recommended tool(s) missing - see Settings > Platform & Tool Status":
        "{count} ابزار پیشنهادی موجود نیست - به تنظیمات > وضعیت بستر و ابزارها مراجعه کنید",
    "Usage: python main.py [--check | --allow-root | --help]": "استفاده: python main.py [--check | --allow-root | --help]",
    "  (no option)  start the interactive Sword menu": "  (بدون گزینه)  منوی تعاملی Sword آغاز میشود",
    "  --check      print platform, paths and external-tool status, then exit (allowed as root: read-only)":
        "  --check      بستر، مسیرها و وضعیت ابزارهای خارجی را چاپ میکند سپس خارج میشود (بهعنوان root مجاز: فقطخواندنی)",
    "  --allow-root start even when running as root on Linux (everything then runs as root)":
        "  --allow-root حتی وقتی بهعنوان root روی لینوکس اجرا میشود، آغاز میشود (همه چیز بهعنوان root اجرا میشود)",
    "  --help       show this message": "  --help       این پیام را نشان میدهد",
    "Sword refuses to start as root on Linux. It only needs root for single commands (nmap -O, hping3, ...) and asks\n"
    "sudo for exactly those, so run it as your normal user.\n"
    "Override (not recommended): --allow-root or SWORD_ALLOW_ROOT=1. Then EVERY command runs as root and there are\n"
    "no per-command confirmations.":
        "Sword روی لینوکس حاضر به اجرا بهعنوان root نیست. تنها برای برخی دستورات (nmap -O، hping3 و ...) به root نیاز دارد و\n"
        "دقیقاً همانها را از sudo میخواهد، پس آن را بهعنوان کاربر عادی خود اجرا کنید.\n"
        "در صورت لزوم (توصیه نمیشود): --allow-root یا SWORD_ALLOW_ROOT=1. در آن صورت هر دستور بهعنوان root اجرا میشود و\n"
        "هیچ تأییدی برای تک تک دستورات وجود نخواهد داشت.",

    # Remaining UI literals (coverage test keeps this list honest)
    "BLUETOOTH": "بلوتوث",
    "Username:": "نام کاربری:",
    "Scanning and analysing...": "در حال اسکن و تجزیه و تحلیل...",
    "Specific Wi-Fi Scan (Find and Scan)": "اسکن Wi-Fi خاص (یافتن و اسکن)",
    "Press Enter to continue to the menu...": "برای بازگشت به منو Enter را فشار دهید...",
    "Name of the custom profile to delete:": "نام نمایه سفارشی برای حذف:",
    "If your device is not rooted, this will fail.": "اگر دستگاه شما root نشده است، این عملیات ناموفق خواهد بود.",
    "Are you sure you want to DELETE ALL reports (JSON & HTML)? (y/n):":
        "آیا مطمئنید میخواهید ALL گزارشها (JSON و HTML) حذف شوند؟ (ب/خ):",
    "No trusted networks: only your current connection's network is watched, with generic checks.":
        "هیچ شبکه مورد اعتمادی وجود ندارد: تنها شبکه اتصال فعلی شما با بررسیهای عمومی نظارت میشود.",
    "Run a scan from any module to generate a report.\nPress Enter...":
        "برای ایجاد گزارش، اسکنی از هر ماژول اجرا کنید.\nبرای ادامه Enter را فشار دهید...",
    "Adapter Information": "اطلاعات آداپتور",
    "Scan Nearby Devices (explicit)": "اسکن دستگاههای اطراف (با درخواست صریح)",
    "Paired & Trusted Devices": "دستگاههای جفت شده و مورد اعتماد",
    "Bluetooth Diagnostics": "تشخیص بلوتوث",
    "Unblock Bluetooth (soft block only)": "رفع مسدودیت بلوتوث (فقط مسدودیت نرمافزاری)",
    "Bluetooth Readiness After Unblock": "آمادگی بلوتوث پس از رفع مسدودیت",
    "Bluetooth Service (start / enable)": "سرویس بلوتوث (آغاز / فعالسازی)",
    "Bluetooth Service": "سرویس بلوتوث",
    "BLUETOOTH SERVICE": "سرویس بلوتوث",
    "Toolbox dependencies were repaired. Reports and settings were left untouched.":
        "وابستگیهای جعبهابزار تعمیر شدند. گزارشها و تنظیمات دستنخورده ماندند.",
    "Install and verify the new toolbox dependencies now?":
        "اکنون وابستگیهای جدید جعبهابزار نصب و تأیید شوند؟",
    "Dependency repair failed; re-run installers/install-linux.sh --repair manually.":
        "تعمیر وابستگیها ناموفق بود؛ دستی installers/install-linux.sh --repair را اجرا کنید.",
    "Start Bluetooth Service": "آغاز سرویس بلوتوث",
    "Enable Bluetooth at Boot": "فعالسازی بلوتوث هنگام بوت",
    "No Bluetooth adapter is present; service actions are not available (UNAVAILABLE).":
        "هیچ آداپتور بلوتوثی موجود نیست؛ اقدامات سرویس در دسترس نیستند (غیرقابل دسترس).",
    "READY": "آماده",
    "MISSING DEPENDENCY": "وابستگی موجود نیست",
    "UNAVAILABLE": "غیرقابل دسترس",
    "REQUIRES PRIVILEGE": "نیاز به مجوز بالا",
    "Cancelled; no radio state was changed.": "لغو شد؛ هیچ وضعیت رادیویی تغییر نکرد.",
    "Sword never bypasses a hard block. Use the hardware switch or UEFI setting.":
        "Sword هرگز مسدودیت سختافزاری را دور نمیزند. از کلید سختافزاری یا تنظیم UEFI استفاده کنید.",
    "Bluetooth was unblocked. Rechecking readiness...": "مسدودیت بلوتوث رفع شد. وضعیت دوباره بررسی میشود...",
    "Unblock Bluetooth now (requires root confirmation) and retry the scan?":
        "اکنون مسدودیت بلوتوث رفع (نیاز به تأیید root) و اسکن دوباره تلاش شود؟",
    "Start a Bluetooth scan now? It is read-only and lasts a few seconds.":
        "اکنون اسکن بلوتوث آغاز شود؟ فقطخواندنی است و چند ثانیه طول میکشد.",
    "Reading Bluetooth adapter information...": "در حال خواندن اطلاعات آداپتور بلوتوث...",
    "Reading paired Bluetooth devices...": "در حال خواندن دستگاههای جفت شده بلوتوث...",
    "Running Bluetooth diagnostics (read-only)...": "در حال اجرای تشخیص بلوتوث (فقطخواندنی)...",
    "Scanning for up to {seconds} seconds... press Ctrl+C to stop early.":
        "اسکن تا {seconds} ثانیه... برای توقف زودهنگام Ctrl+C را فشار دهید.",
    "Scan finished after its timeout.": "اسکن پس از اتمام زمان آن تمام شد.",
    "Scan stopped by user.": "اسکن توسط کاربر متوقف شد.",
    "No nearby Bluetooth devices were found.": "هیچ دستگاه بلوتوث اطرافی یافت نشد.",
    "No paired Bluetooth devices were found.": "هیچ دستگاه بلوتوث جفت شدهای یافت نشد.",
    "No Bluetooth adapter is available (UNAVAILABLE).": "هیچ آداپتور بلوتوثی در دسترس نیست (غیرقابل دسترسی).",
    "Bluetooth tools only inspect adapters and discover devices. They never pair, connect, spoof, jam or change "
    "adapter settings. Only observe devices you are allowed to observe.":
        "ابزارهای بلوتوث تنها آداپتورها را بررسی و دستگاهها را کشف میکنند. آنها هرگز جفت نمیشوند، متصل نمیشوند، "
        "جعل یا اخلال نمیکنند و تنظیمات آداپتور را تغییر نمیدهند. تنها دستگاههایی را مشاهده کنید که اجازه دارید.",
}
