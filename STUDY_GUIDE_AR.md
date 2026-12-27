# دليل المذاكرة الكامل — `win-live-triage`

> اسكريبت PowerShell واحد **Read-Only** بدون أي مكتبات خارجية لجمع أدلة الـ **Live Triage** من أي جهاز Windows، مع تقرير HTML جاهز وملفات CSV منظمة و SHA-256 chain-of-custody.

---

## 1) ليه الاسكريبت ده مهم لشغل SOC Tier-less؟

في أي حادثة حقيقية (مثلاً Alert على MDE أو CrowdStrike)، بدل ما تدخل على الجهاز وتجمع البيانات بإيدك أمر ورا أمر وتضيّع وقت أو تغيّر timestamps:
- بتشغّل `Invoke-WinLiveTriage.ps1` مرة واحدة (محلياً أو عبر **MDE Live Response** أو **CrowdStrike RTR**).
- بيطلعلك **Snapshot كامل موثّق بالهاشات** تقدر تحلّله فوراً أو تبعته لـ DFIR / Incident Report.

---

## 2) تشغّله إزاي؟

```powershell
# تشغيل عادي آخر 24 ساعة مع ضغط ZIP + ملف SHA256
.\Invoke-WinLiveTriage.ps1 -HoursBack 24 -Zip

# تشغيل سريع جداً (لو الجهاز تقيل أو مستعجل)
.\Invoke-WinLiveTriage.ps1 -OutputDir C:\Temp\Triage -SkipHashing -SkipEventLogs -Zip -Quiet

# فحص عميق آخر 72 ساعة مع كل الـ Scheduled Tasks
.\Invoke-WinLiveTriage.ps1 -HoursBack 72 -IncludeAllTasks -MaxEvents 500 -Zip
```

### شرح كل Parameter
| Flag | وظيفته |
| --- | --- |
| `-OutputDir` | المكان اللي هيتعمل جواه فولدر `Triage_<HOST>_<UTC>`. |
| `-HoursBack` | كام ساعة لورا يجيب منها ملفات حديثة و Event Logs (افتراضي `24`). |
| `-MaxEvents` | أقصى عدد Events لكل Channel (افتراضي `300`). |
| `-MaxFiles` | أقصى عدد ملفات حديثة يجمعها (افتراضي `500`). |
| `-SkipHashing` | يلغي حساب SHA-256 وفحص الـ Digital Signature عشان السرعة. |
| `-SkipEventLogs` | يلغي سحب الـ Event Logs. |
| `-SkipBrowserHistory` | يلغي سحب الـ Browser History والـ Downloads. |
| `-SkipWebLogs` | يلغي سحب الـ Web Server Logs (IIS / Apache / Nginx / Tomcat). |
| `-CopyBrowserDbs` | يحفظ نسخ خام من ملفات SQLite (`History` / `places.sqlite`) جوه `browser_artifacts\` لفتحها بـ Hindsight أو DB Browser. |
| `-IncludeAllTasks` | يجيب كل الـ Scheduled Tasks بما فيها بتاعة Microsoft. |
| `-Zip` | يضغط الفولدر كله في `.zip` ويطلع جنبه ملف `.sha256`. |
| `-Quiet` | يقلل الطباعة على الشاشة (ممتاز في RTR / Live Response). |

---

## 3) بتبص على إيه الأول لما التقرير يطلع؟ (Triage Workflow)

### الخطوة 1: افتح `report.html`
بص على قسم **Heuristic Highlights** بالأولوية:
1. **`HIGH`**:
   - Office أو Browser (`winword`, `chrome`, `msedge`) مشغّل Script Host (`powershell`, `mshta`, `wscript`, `rundll32`).
   - Script Host عنده اتصال TCP **Public / Established** خارج الشبكة.
   - Windows Defender Real-Time Protection متقفل.
   - Service ملفها جوه مسار writable زي `Temp` / `AppData` / `ProgramData`.
   - WMI Event Subscription مخصصة (مش `BVTFilter` / `SCM Event Log`).
   - Event IDs خطيرة زي `1102` (مسح Security Log) أو `104` (مسح System Log) أو `1116` (Defender Detection) أو `5001` (إيقاف Defender).
2. **`MEDIUM`**:
   - عملية **غير موقّعة** (Unsigned) شغالة من مسار مستخدم (`AppData`, `Temp`, `Downloads`, `Public`).
   - Arguments مشبوهة في سطر الأوامر (`-enc`, `-w hidden`, `frombase64string`, `downloadstring`, `iex`, `irm`).
   - Run key أو Scheduled Task خارج Microsoft بتشاور على سكريبت أو مسار writable.

### الخطوة 2: راجع `processes.csv` و `network_connections.csv`
- اربط بين الـ **`PID`** في `network_connections.csv` والـ **`PID`** في `processes.csv` عشان تعرف **مين اللي بيتصل بالـ Public IP**.
- لو لقيت عملية غريبة: ابص على `ParentName`, `CommandLine`, `SigStatus`, `Signer`, و `SHA256` (وقارنه بـ VirusTotal / Threat Intel في شغلك).

### الخطوة 3: اتأكد من الـ Persistence
- **`persistence_runkeys.csv`**: مفاتيح `Run` و `RunOnce` في `HKLM` و `HKCU` و `WOW6432Node`.
- **`persistence_startup.csv`**: أي اختصار `.lnk` أو `.exe` أو سكريبت في مجلد Startup.
- **`persistence_tasks.csv`**: أي Task غير Microsoft — بص على `Actions` و `RunAs` و `Author`.
- **`persistence_services.csv`**: أي Service خارج `svchost.exe` — راجع `PathName` و `SigStatus`.
- **`persistence_wmi.csv`**: أخطر persistence مخفية — `__EventFilter` و `CommandLineEventConsumer` و `ActiveScriptEventConsumer`.

### الخطوة 4: راجع `recent_files.csv` + **Browser History & Downloads**
- **`browser_history.csv` و `browser_downloads.csv`**: بيجمع تاريخ التصفح والتحميلات من **Edge / Chrome / Brave / Firefox** (حتى لو المتصفح شغال — عن طريق قراءة آمنة `FileShare.ReadWrite` من غير قفل الملف الأصلي!).
  - لو **Python** موجود على الجهاز → بيحلل SQLite ويحول الـ timestamps (`WebKit 1601` / `PRTime 1970`) لـ **UTC** ويطلع CSV جاهز.
  - لو Python مش موجود → بيحفظ نسخ خام جوه `browser_artifacts\` تفتحها أوفلاين بـ **DB Browser for SQLite** أو **Hindsight**.
- عمود **`MotW`** في `recent_files.csv` بيقرأ الـ Alternate Data Stream اللي اسمه `Zone.Identifier`.
- لو موجود فيه `ZoneId=3` ومعاه **`HostUrl=`** و **`ReferrerUrl=`**، ده معناه إن الملف نزل من الإنترنت وبيعرفك **نزل من أنهي موقع بالظبط**!

### الخطوة 4ب: أدلة تنفيذ واتصال وتخزين إضافية
- **`ps_history.csv`**: آخر 300 أمر كتبه اليوزر في PowerShell (`ConsoleHost_history.txt`) — كنز حقيقي في حالات **ClickFix** أو أي hands-on-keyboard.
- **`prefetch_listing.csv`**: أسماء وأوقات ملفات `.pf` في `C:\Windows\Prefetch` — دليل تشغيل برنامج حتى لو اتحذف من الجهاز! (محتاج Admin).
- **`hosts_file.txt` / `proxy_settings.json` / `firewall_profiles.csv`**: كشف تعديل الـ hosts، اختطاف الـ proxy، أو إغلاق Windows Firewall.
- **`usb_devices.csv`**: الأجهزة التخزينية (USB Flash Drives) اللي اتركبت في الجهاز قبل كده (`USBSTOR`) — مهم في تحقيقات تسريب البيانات.
- **`web_logs_inventory.csv` + `web_logs\`**: لو الجهاز **Web Server** بيكتشف تلقائياً النوع (**IIS / Apache / Nginx / Tomcat**) ويجمع اللوجات الحديثة (بحد أقصى 5 MB للملف و 25 MB إجمالي، ولو الملف كبير بياخد آخر 2000 سطر عشان ميعطلش السيرفر أو التحميل من RTR!).

### الخطوة 5: احفظ الـ Integrity (`hashes.csv` و `manifest.json`)
- لو الحادثة اتصعّدت لـ IR، ملف `.zip.sha256` و `hashes.csv` بيثبتوا إن الأدلة متلعبتش فيها بعد وقت الجمع (**Chain of Custody**).

---

## 4) معاني أهم الـ Event IDs اللي الاسكريبت بيجيبها

| Log | Event ID | معناه السريع |
| --- | ---: | --- |
| Security | `4624` / `4625` | تسجيل دخول ناجح / فاشل |
| Security | `4688` | إنشاء عملية جديدة (مع Command Line لو متفعل Audit) |
| Security | `4698` | إنشاء Scheduled Task |
| Security | `4720` / `4732` | إنشاء مستخدم جديد / إضافته لجروب (زي Administrators) |
| Security | `1102` | مسح سجل Security Log ⚠️ |
| System | `7045` | تثبيت Service جديدة |
| System | `104` | مسح أي Event Log ⚠️ |
| System | `6005` / `6006` | تشغيل / إيقاف خدمة الـ Event Log (أوقات إعادة التشغيل) |
| PowerShell | `4104` / `4103` | Script Block Logging / Module Logging |
| Defender | `1116` / `1117` | رصد تهديد / اتخاذ إجراء ضده |
| Defender | `5001` / `5007` | تعطيل الحماية / تغيير إعدادات Defender |
| Sysmon | `1` / `3` / `11` / `13` / `22` | Process / Network / File Create / Registry Set / DNS Query |

---

## 5) إزاي تطوره بنفسك (أفكار لـ v2)
- إضافة Collector لـ **Browser Downloads / History** (بدون قفل قاعدة البيانات — بنسخة temp).
- إضافة **Scheduled Task XML export** للمهام المشبوهة.
- ربط مخرجات CSV مباشرة بمشروع رقم 3 **`Multi-Artifact Timeline Builder`** عشان يدمجهم في Timeline واحد زمنياً!
