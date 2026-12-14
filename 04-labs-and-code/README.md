# المعمل التطبيقي ومحرك الكشف الذكي (`04-labs-and-code`)

تنفيذ برمجي متكامل بلغة `Python` (بدون الحاجة لأي عتاد راديوي `SDR`) لمحرك الكشف الهجين **`O-RAN Physics-Informed & Protocol-State Handover Guard`**:

1. **`03-detection-engine/handover_guard.py`** — محرك الكشف الأساسي:
   - فحص معادلة **`3GPP Event A3`** (`Mn - Hys > Ms + Off`).
   - **حارس الفيزياء الثلاثي (`PhysicsHandoverGuard`)** قبل الموافقة على أي `X2/Xn Handover`:
     1. تناقض مسافة **`Timing Advance (TA)`** مع الحد الأعلى الفيزيائي لقوة إشارة البرج الجار (`Path-Loss Bound`).
     2. قفزة انحدار الإشارة غير الفيزيائية (`dRSRP / dt`) عند تشغيل برج `StingRay` فجأة بجوار الضحية.
     3. شذوذ الترابط المكاني (`Spatial Correlation Anomaly`) مقارنةً ببقية الأبراج المجاورة.
   - **آلة حالات البروتوكول (`analyze_protocol_events`)**: رصد هجمات خفض الجيل `TAU/Attach Reject` قبل المصادقة، طلبات `IMSI` الصريحة، إلغاء التشفير (`A5/0` / `EEA0` / `NEA0`)، وسلاسل `RLF -> 2G`.
2. **`02-virtual-ran-lab/simulate_traces.py`** — مولّد سيناريوهات القياس (`Benign Vehicular Handover` مقابل `StingRay PCI-120 Overshadowing + RLF Trap`).
3. **`01-pcap-analysis/rrc_nas_analyzer.py`** — أداة `CLI` لتحليل ملفات التتبع وتشغيل العرض التفاعلي المباشر:
   ```bash
   python3 "04-labs-and-code/01-pcap-analysis/rrc_nas_analyzer.py"
   ```
