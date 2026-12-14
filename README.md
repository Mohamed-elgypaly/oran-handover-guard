# oran-handover-guard — 4G / 5G / O-RAN Physics-Informed & 3GPP NAS/RRC Handover Guard

[![Telecom Handover Guard CI](https://github.com/Mohamed-elgypaly/oran-handover-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohamed-elgypaly/oran-handover-guard/actions/workflows/ci.yml)

Physics-informed **O-RAN Security xApp / Handover Guard** and **3GPP TS 24.301 / 24.501 / 44.018 binary signaling dissector** combined with an open Arabic reference manual on cellular handover mechanics (`2G / 4G / 5G / O-RAN`) and Fake Base Station (`StingRay` / IMSI Catcher) defenses.

---

## Architecture & Detection Capabilities (`04-labs-and-code/`)

1. **Connected-Mode `3GPP Event A3` Physics Invariants (`03-detection-engine/handover_guard.py`):**
   - **Timing Advance (`TA`) vs. Inter-Site Distance Bound:** Combines `TA` propagation radius (`78.125 m/step`) with the triangle inequality and per-Resource-Element 3GPP `RSRP` Line-of-Sight path-loss ceiling (`20 MHz / 1,200 subcarriers`) to catch nearby `PCI`-overshadowing rogue stations claiming impossible signal strength for a distant macro cell.
   - **Signal Gradient Bound (`dRSRP / dt`):** Flags unphysical step-function power surges (`> 12 dB/s`) characteristic of software-defined radio (`SDR`) power-ramping attacks.
   - **Spatial Neighbor Correlation:** Detects isolated single-`PCI` surges while co-located surrounding macro sectors remain static.
2. **Binary 3GPP Signaling Dissector & Protocol State Machine (`01-pcap-analysis/nas_pdu_dissector.py`):**
   - Decodes raw over-the-air hexadecimal PDUs and Wireshark `tshark -T json` captures across **LTE EPS NAS (`TS 24.301`)**, **5GS NAS (`TS 24.501`)**, and **GSM RR (`TS 44.018`)**.
   - Flags unauthenticated `TAU Reject` / `Attach Reject` / `Registration Reject` downgrade causes (`#7`, `#8`, `#14`), plaintext pre-auth `IMSI` probes (`Identity Request 0x55`), and null-cipher `Security Mode Command` downgrades (`EEA0`, `NEA0`, `A5/0`).

### Quickstart & CLI Usage

```bash
# 1. Run the 14-test automated verification suite
pytest -v

# 2. Run the benign vehicular vs. StingRay PCI-overshadowing virtual RAN simulation
python3 04-labs-and-code/01-pcap-analysis/rrc_nas_analyzer.py

# 3. Dissect raw 3GPP hex signaling frames (TAU Reject #7 -> IMSI Request -> GSM A5/0)
python3 04-labs-and-code/01-pcap-analysis/rrc_nas_analyzer.py \
  --hex-pdu 074b07 075501 063500 \
  --fail-on-attack
```

---

# الدليل والمرجع العربي الشامل لأمن شبكات المحمول وثغرات الـ Handover (من الصفر)

> **هدف هذا المشروع المزدوج:**
> 1. **مرجع تعليمي عربي مفتوح (من تحت الصفر):** يشرح بلغة هندسية بسيطة ورسومات واضحة كيف تعمل شبكات المحمول (`2G / 4G / 5G / O-RAN`)، وكيف تتم عمليات الـ `Handover`، وكيف تستغلها المحطات الوهمية (`Fake Base Stations / StingRay`)، ليكون خريطة طريق واضحة لأي طالب أو باحث يبدأ في المجال.
> 2. **مشروع بحثي وتطبيقي متكامل (`v1.1.0`):** محرك كشف فيزيائي وبروتوكولي (`Physics-Informed & 3GPP Binary NAS/RR Handover Guard`) مع مفكك حزم `3GPP` الثنائية ومحاكاة بدون هاردوير، مجرّب بـ `14` اختباراً آلياً.

---

## فهرس الكتاب المرجعي وخريطة الطريق (اقرأ بالترتيب)

### 0. القاموس التأسيسي وخطة الطريق
* [**قاموس مصطلحات شبكات المحمول وأمنها (من تحت الصفر)**](./00-glossary/telecom-security-dictionary.md) — فك طلاسم كل اختصار إنجليزي بالتشبيهات اليومية.
* [**خريطة الطريق العملية (`ROADMAP.md`)**](./ROADMAP.md) — خطة المراحل الـ 5 من الفهم النظري حتى بناء المعمل ونظام الكشف الذكي.

### 1. الأساسيات من تحت الصفر (`01-fundamentals/`)
* [**الفصل الأول: رحلة الموبايل من لحظة فتح الباور لحد ما يلقط الشبكة**](./01-fundamentals/01-mobile-journey-from-power-on.md) — المعالج الراديوي `Baseband`، الشريحة `SIM`، الإذاعة `SIBs`، المصادقة `AKA`، وفجوة ما قبل التشفير.
* [**الفصل الثاني: تطور الأجيال (`2G` ← `4G` ← `5G` ← `O-RAN`) وقصة التشفير**](./01-fundamentals/02-generations-2g-4g-5g-and-oran.md) — الفرق الجوهري بين `Encryption` و `Integrity`، الفرق بين `5G NSA` و `5G SA`، ولماذا يمثل `O-RAN` مستقبل الدفاع.

### 2. تشريح الـ Handover وهجمات الأبراج الوهمية (`02-handover-and-attacks/`)
* [**الفصل الثالث: تشريح الـ `Cell Reselection` والـ `Handover` تحت الميكروسكوب**](./02-handover-and-attacks/01-handover-mechanics-step-by-step.md) — الفرق بين الخمول والاتصال، معادلة `Event A3` و `RSRP`، وخطوات التحويل الخمس.
* [**الفصل الرابع: تشريح الـ `StingRay` ومسارات الهجوم والدفاع الفيزيائي**](./02-handover-and-attacks/02-stingray-and-handover-attacks-and-defenses.md) — معمارية `MitM Relay`، هجوم خفض الجيل في الخمول، هجوم `PCI Spoofing + RLF Trap` أثناء المكالمة، وكيف يكشفه حارس الفيزياء `Physics Guard`.

### 3. المكتبة العلمية والأدوات الموثقة (`03-papers-and-sources/`)
* [**الأوراق البحثية الموثقة، معايير `3GPP`، الداتاسيت، وأدوات الكود المفتوح**](./03-papers-and-sources/01-verified-papers-standards-and-repos.md) — ملخصات مركزة بروابط مباشرة وموثقة لأهم أبحاث المجال ومستودعات `GitHub`.

### 4. المعمل العملي والكود المنفذ (`04-labs-and-code/`)
* [`01-pcap-analysis/nas_pdu_dissector.py`](./04-labs-and-code/01-pcap-analysis/nas_pdu_dissector.py) & [`rrc_nas_analyzer.py`](./04-labs-and-code/01-pcap-analysis/rrc_nas_analyzer.py) — تفكيك رسائل `NAS-EPS` و`NAS-5GS` و`GSM-RR` الثنائية (`Hex PDUs` و`tshark -T json`).
* [`02-virtual-ran-lab/simulate_traces.py`](./04-labs-and-code/02-virtual-ran-lab/simulate_traces.py) — مولّد مسارات التسليم الطبيعي وهجمات `PCI-Overshadowing` بدون هاردوير.
* [`03-detection-engine/handover_guard.py`](./04-labs-and-code/03-detection-engine/handover_guard.py) — محرك `PhysicsHandoverGuard` و`analyze_protocol_events`.
