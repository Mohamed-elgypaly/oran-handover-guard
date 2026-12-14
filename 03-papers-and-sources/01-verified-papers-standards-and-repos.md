# المكتبة العلمية الموثقة: الأبحاث، معايير `3GPP`، الداتاسيت، وأدوات الكود المفتوح

هذا الملف هو **المرجع الموثق بالمصادر والروابط المباشرة** لبناء القسم النظري (`Literature Review`) والعملي لأي بحث علمي أو مشروع تخرج في أمن شبكات المحمول والـ `Handover`.

---

## 1. الأوراق البحثية التأسيسية والحديثة (مرتبة حسب أولوية القراءة)

> **نصيحة ذهبية لقراءة أي ورقة بحثية:** لا تقرأ الـ 15 صفحة من الجلدة للجلدة في أول مرة! اقرأ بهذا الترتيب: **الملخص (`Abstract`) ← رسومات الهجوم (`Attack Sequence Diagrams`) ← قسم المعمل والتجارب (`Experimental Setup`) ← النتائج والنقص المتبقي (`Limitations`)**.

### الورقة 1 (العمود الفقري لموضوع الـ Handover):
* **العنوان:** *Don't hand it Over: Vulnerabilities in the Handover Procedure of Cellular Telecommunications*
* **الباحثون والمؤتمر:** Evangelos Bitsikas & Christina Pöpper (NYU Abu Dhabi) — **ACSAC 2021**
* **الرابط الرسمي الموثق (DOI):** https://doi.org/10.1145/3485832.3485914
* **ملخصها في 4 نقط بالعربي:**
  1. **المشكلة:** أثبتت لأول مرة عملياً أن إجراءات الـ `Handover` في `4G LTE` و`5G NSA` و`5G SA` يمكن استغلالها ببرج وهمي رخيص التكلفة.
  2. **كيف نفذوها:** انتحال `PCI` وتردد خلية مجاورة حقيقية مع رفع طاقة البث (`Overshadowing`) لإجبار الموبايل على إرسال `MeasurementReport` يخدع البرج الخادم.
  3. **الأدوات المستخدمة:** `srsRAN` + `Open5GS` + راديو برمجي `USRP B210`.
  4. **الفجوة اللي تقدر تبني عليها:** الورقة ركزت على إثبات الهجوم واقتراحات نظرية عامة، ولم تبنِ نظام كشف لحظي (`Real-time O-RAN xApp / Physics-Informed IDS`) يوقف الهجوم تلقائياً داخل الشبكة.

---

### الورقة 2 (أحدث مرجع لكشف الأبراج الوهمية والهجمات متعددة المراحل + Dataset حقيقية):
* **العنوان:** *Gotta Detect 'Em All: Fake Base Station and Multi-Step Attack Detection in Cellular Networks (FBSDetector)*
* **الباحثون والمؤتمر:** Kazi Samin Mubasshir, Imtiaz Karim, Elisa Bertino (Purdue University) — **USENIX Security 2025**
* **رابط الورقة الرسمي:** https://www.usenix.org/conference/usenixsecurity25/presentation/mubasshir
* **رابط الكود والداتاسيت (`FBSAD` و `MSAD`):** https://github.com/SysNetS/fbsdetector
* **ملخصها في 4 نقط بالعربي:**
  1. **المشكلة:** المهاجم الحقيقي مبيعملش خطوة واحدة بس، بل بيعمل هجوم مركب (`Multi-Step Attack`: مثلاً اختطاف `Handover` يتبعه `TAU Reject` يتبعه سحب هوية أو `DoS`).
  2. **كيف نفذوها:** جمعوا ترافيك حقيقي لرسائل `RRC` و `NAS` لـ 21 سيناريو هجومي، وبنوا نموذج ذكاء اصطناعي من طبقتين (`Stateful LSTM` للرسائل + `Graph Neural Network` لتسلسل الهجوم).
  3. **الكنز العملي ليك:** نشروا ملفات الـ `PCAP` والـ `CSV` كاملة مجاناً على GitHub! تقدر تنزلها وتفتح الرسائل الحقيقية في `Wireshark` وتجرّب عليها خوارزمياتك بدون شراء أي جهاز راديو.
  4. **الفجوة اللي تقدر تبني عليها:** النظام يعمل من جهة الموبايل (`UE-Side`) ويحتاج صلاحيات وصول للمودم غير متاحة للمستخدم العادي، كما أنه لا يدمج القياسات الفيزيائية من جهة الشبكة مثل `Timing Advance`.

---

### الورقة 3 (الفحص الممنهج لبروتوكولات الجيل الرابع — الكلاسيكية الأشهر):
* **العنوان:** *LTEInspector: A Systematic Approach for Adversarial Testing of 4G LTE*
* **الباحثون والمؤتمر:** Syed Rafiul Hussain et al. (Purdue & University of Iowa) — **NDSS 2018**
* **رابط الورقة الرسمي:** https://www.ndss-symposium.org/ndss2018/ndss-2018-programme/lteinspector-systematic-approach-adversarial-testing-4g-lte/
* **رابط النماذج على GitHub:** https://github.com/relentless-warrior/LTEInspector
* **أهميتها ليك:** الورقة اللي علمت الباحثين إزاي يحولوا مواصفات `3GPP` لآلة حالات (`Finite State Machine`) ويكتشفوا الثغرات في إجراءات `Attach` و `Paging` و `Detach` بشكل رياضي ممنهج.

---

### الورقة 4 (اختبار ثغرات شرائح المودم `Baseband` في الجيل الخامس):
* **العنوان:** *Logic Gone Astray: A Security Analysis Framework for the Control Plane Protocols of 5G Basebands (5GBaseChecker)*
* **الباحثون والمؤتمر:** Penn State University (SyNSec Lab) — **USENIX Security 2024**
* **رابط الورقة الرسمي:** https://www.usenix.org/conference/usenixsecurity24/presentation/tu
* **رابط الكود:** https://github.com/SyNSec-den/5GBaseChecker
* **أهميتها ليك:** فحصت 19 موبايل وشريحة `5G` حقيقية في السوق، وأثبتت إن حتى لو معيار `3GPP` سليم نظرياً، المبرمجين في شركات الشرائح بيغلطوا في الكود وبيخلوا الموبايل يقبل رسائل خطيرة من برج وهمي بدون مصادقة!

---

### الورقة 5 (دليل بناء معمل اختبار `5G SA` مفتوح المصدر):
* **العنوان:** *ASTRA-5G: Automated Over-the-Air Security Testing for 5G SA Devices*
* **الباحثون والمؤتمر:** Evangelos Bitsikas et al. — **ACM WiSec 2024**
* **الرابط الرسمي (DOI):** https://doi.org/10.1145/3643833.3656141
* **رابط الكود:** https://github.com/s21sm/ASTRA-5G
* **أهميتها ليك:** مرجع معماري ممتاز يشرح إزاي الباحثين بيعدّلوا في كود `srsRAN` و `Open5GS` عشان يحقنوا رسائل اختبار في طبقات `RRC` و `NAS`.

---

### الورقة 6 (أبحاث حديثة من `arXiv` حول تأمين مصادقة الـ Handover في 5G وما بعدها):
* **العنوان:** *DTHA: A Digital Twin-Assisted Handover Authentication Scheme for 5G and Beyond* (يونيو 2025)
* **رابط الورقة المفتوح (arXiv PDF):** https://arxiv.org/pdf/2506.11669v1
* **أهميتها ليك:** مثال حديث على كيف يحاول الباحثون تسريع وتأمين التحقق أثناء الـ `Handover` دون كسر شرط السرعة الزمنية (`Latency`).

---

## 2. قاموس معايير `3GPP` الرسمية (إمتى تفتح كل ملف وفين تبص؟)

مستندات `3GPP` هي "القانون الرسمي" اللي كل شركات العالم بتصنع الموبايلات والأبراج على أساسه. كل ملف بيبقى مئات الصفحات، فمتقرأهوش ككتاب — افتحه **كقاموس** في الأجزاء دي بس:

| رقم المعيار | اسمه ووظيفته | الفصول اللي تهمك فيه بس |
| :--- | :--- | :--- |
| **`3GPP TS 36.331`** (4G)<br>**`3GPP TS 38.331`** (5G) | بروتوكول الراديو **`RRC`** | ابحث جواه عن كلمة `MeasurementReport` و `Event A3` و `RRCReconfiguration` و `SIB1` عشان تشوف الحقول الحقيقية بالظبط جوه كل رسالة. |
| **`3GPP TS 33.401`** (4G)<br>**`3GPP TS 33.501`** (5G) | معمارية الأمن والتشفير | ابحث عن `AKA` (المصادقة) و `Key hierarchy` و `Handover key derivation` (إزاي المفاتيح بتتغير وقت النقل بين برجين). |
| **`3GPP TR 33.809`** | **أهم تقرير رسمي عن الأبراج الوهمية!** (*Study on 5G Security Enhancements against False Base Stations*) | ده التقرير اللي مهندسين `3GPP` نفسهم اعترفوا فيه بثغرات الأبراج الوهمية وانتحال الـ `PCI` ورسائل `SIBs` واقترحوا فيه حلول مستقبلية! استشهادك بالملف ده في مشروعك يخلي أي مناقش يحترمك فوراً. |

---

## 3. الترسانة العملية: أهم الأدوات المفتوحة المصدر (`Open-Source Stack`)

| الأداة | الرابط الرسمي | بنستخدمها في إيه؟ |
| :--- | :--- | :--- |
| **`Open5GS`** | https://github.com/open5gs/open5gs | بناء **قلب الشبكة (`Core Network`)** الكامل لـ `4G` و `5G SA` على جهازك مجاناً. |
| **`srsRAN Project`** | https://github.com/srsran/srsRAN_Project | بناء **برج الجيل الخامس (`gNB`)** ودعم تعدد الخلايا والـ `Handover` بدون هاردوير عبر **`ZeroMQ`**. |
| **`srsRAN 4G` (`srsUE`)** | https://github.com/srsran/srsRAN_4G | تشغيل **موبايل برمجي (`Virtual UE`)** و**برج جيل رابع (`eNB`)** فوق `ZeroMQ`. |
| **`Wireshark`** | https://www.wireshark.org | الميكروسكوب اللي بيفكك ملفات الـ `PCAP` ويعرضلك كل حقل جوه رسائل `RRC` و `NAS` و `NGAP/S1AP`. |
| **`EFF Rayhunter`** | https://github.com/EFForg/rayhunter | أداة مفتوحة المصدر بـ `Rust` من منظمة `EFF` بتركب على راوتر هوائي رخيص بشريحة Qualcomm لرصد محاولات الـ `StingRay` في الشارع. |

---

## 4. رواد المجال عالمياً (عشان تتابع أبحاثهم أول بأول على Google Scholar و LinkedIn)

1. **Evangelos Bitsikas & Christina Pöpper** *(معمل CSP-Lab في NYU Abu Dhabi / Northeastern)*: ملوك أبحاث هجمات الـ `Handover` وأطر اختبار `5G SA`.
2. **Syed Rafiul Hussain** *(قائد معمل SyNSec في Penn State)*: رائد الفحص الممنهج لبروتوكولات `4G/5G` وشرائح الـ `Baseband` (`LTEInspector`, `5GBaseChecker`).
3. **Imtiaz Karim & Elisa Bertino** *(جامعة Purdue)*: أصحاب `FBSDetector` والداتاسيت المفتوحة للأبراج الوهمية.
4. **Yongdae Kim** *(معهد KAIST في كوريا الجنوبية)*: من أقدم وأقوى عمالقة اكتشاف الثغرات الحقيقية في شبكات المشغلين التجارية وشرائح المودم.
5. **Altaf Shaik & Ravishankar Borgaonkar** *(TU Berlin / SINTEF)*: رواد الهجمات العملية على خصوصية المشتركين وكشف أجهزة الـ `StingRay`.
6. **فريق SRLabs (Karsten Nohl — برلين)**: الفريق التطبيقي الأشهر في العالم وأصحاب أداة `SnoopSnitch`.
