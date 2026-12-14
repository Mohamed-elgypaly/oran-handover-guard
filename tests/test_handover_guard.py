import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "04-labs-and-code"))
for sub in ("03-detection-engine", "02-virtual-ran-lab", "01-pcap-analysis"):
    p = os.path.join(ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from handover_guard import (  # noqa: E402
    MeasurementSample,
    PhysicsHandoverGuard,
    ProtocolEvent,
    analyze_protocol_events,
    check_event_a3,
)
from nas_pdu_dissector import (  # noqa: E402
    dissect_pdu_hex,
    dissect_pdu_sequence,
    parse_tshark_json_packets,
)
from simulate_traces import (  # noqa: E402
    default_topology,
    generate_benign_vehicular_trace,
    generate_pci_overshadowing_attack_trace,
)


def test_event_a3_entering_condition():
    assert check_event_a3(-89.0, -81.0, offset_db=3.0, hysteresis_db=1.0) is True
    assert check_event_a3(-89.0, -85.5, offset_db=3.0, hysteresis_db=1.0) is False


def test_benign_vehicular_handover_is_approved_with_zero_alerts():
    guard = PhysicsHandoverGuard(default_topology())
    decisions = [guard.evaluate_measurement(s) for s in generate_benign_vehicular_trace()]
    final = decisions[-1]
    assert final.event_a3_triggered is True
    assert final.allow_handover is True
    assert final.target_pci == 120
    assert final.risk_score == 0
    assert final.alerts == []


def test_pci_overshadowing_stingray_is_blocked_by_all_three_physics_checks():
    guard = PhysicsHandoverGuard(default_topology())
    attack = generate_pci_overshadowing_attack_trace()
    decisions = [guard.evaluate_measurement(s) for s in attack["measurements"]]

    hijack = decisions[-1]
    assert hijack.event_a3_triggered is True
    assert hijack.allow_handover is False
    assert hijack.risk_score == 100
    joined = "\n".join(hijack.alerts)
    assert "TA_DISTANCE_CONTRADICTION" in joined
    assert "UNPHYSICAL_SIGNAL_SPIKE" in joined
    assert "SPATIAL_CORRELATION_ANOMALY" in joined


def test_unknown_unregistered_neighbor_pci_is_blocked():
    guard = PhysicsHandoverGuard(default_topology())
    rogue_sample = MeasurementSample(
        timestamp_s=1.0,
        serving_pci=101,
        serving_rsrp_dbm=-82.0,
        timing_advance=2,
        neighbor_rsrp_dbm={999: -65.0},
    )
    verdict = guard.evaluate_measurement(rogue_sample)
    assert verdict.event_a3_triggered is True
    assert verdict.allow_handover is False
    assert any("UNKNOWN_PCI" in a for a in verdict.alerts)


def test_protocol_fsm_detects_bidding_down_imsi_catch_and_null_cipher():
    attack = generate_pci_overshadowing_attack_trace()
    verdict = analyze_protocol_events(attack["protocol_events"])
    assert verdict["malicious"] is True
    assert verdict["risk_score"] == 100
    codes = "\n".join(verdict["alerts"])
    assert "PRE_AUTH_NAS_REJECT" in codes
    assert "MULTI_STAGE_2G_CAPTURE" in codes
    assert "PLAINTEXT_IMSI_PROBE" in codes
    assert "NULL_CIPHER_DOWNGRADE" in codes

    benign_events = [
        ProtocolEvent(0.1, "RRC", "SIB1", authenticated=False, tac=1001),
        ProtocolEvent(0.4, "RRC", "SECURITY_MODE_COMMAND", authenticated=True, cipher_algo="NEA2"),
    ]
    clean = analyze_protocol_events(benign_events)
    assert clean["malicious"] is False
    assert clean["risk_score"] == 0


def test_dissect_lte_plain_imsi_vs_guti_identity_request():
    # TS 24.301: 0x07 (Plain EPS EMM), 0x55 (Identity Request), 0x01 (IMSI) vs 0x06 (GUTI)
    imsi_ev = dissect_pdu_hex("07 55 01", timestamp_s=1.0)
    assert imsi_ev.layer == "NAS-EPS"
    assert imsi_ev.message_type == "IDENTITY_REQUEST_IMSI"
    assert imsi_ev.authenticated is False

    guti_ev = dissect_pdu_hex("075506", timestamp_s=1.5)
    assert guti_ev.message_type == "IDENTITY_REQUEST_TYPE_6"
    verdict = analyze_protocol_events([guti_ev])
    assert verdict["malicious"] is False
    assert verdict["risk_score"] == 0


def test_dissect_lte_tau_reject_and_attach_reject_downgrade_causes():
    # 0x07 (Plain EPS EMM), 0x4B (TAU Reject), 0x07 (EMM cause #7: EPS services not allowed)
    tau = dissect_pdu_hex("07:4b:07", timestamp_s=0.2)
    assert tau.message_type == "TAU_REJECT"
    assert tau.authenticated is False
    assert tau.reject_cause == 7

    # 0x07, 0x44 (Attach Reject), 0x0E (EMM cause #14: EPS services not allowed in this PLMN)
    att = dissect_pdu_hex("0x07440e", timestamp_s=0.4)
    assert att.message_type == "ATTACH_REJECT"
    assert att.reject_cause == 14

    verdict = analyze_protocol_events([tau])
    assert verdict["malicious"] is True
    assert "cause #7" in verdict["alerts"][0]


def test_dissect_integrity_protected_lte_smc_eea2_vs_null_eea0():
    # SecHdr=0x3 (Integrity protected with new EPS security context) | PD=0x7 -> 0x37
    # + 4-byte MAC (deadbeef) + 1-byte SQN (01) + inner plain NAS: 07 5d 21 (EEA2 + EIA1)
    smc_eea2 = dissect_pdu_hex("37 deadbeef 01 07 5d 21", timestamp_s=2.0)
    assert smc_eea2.authenticated is True
    assert smc_eea2.message_type == "SECURITY_MODE_COMMAND"
    assert smc_eea2.cipher_algo == "128-EEA2"
    assert analyze_protocol_events([smc_eea2])["malicious"] is False

    # Null cipher EEA0 selected (0x01 -> cipher bits 7..5 == 0 -> EEA0)
    smc_eea0 = dissect_pdu_hex("37 deadbeef 01 07 5d 01", timestamp_s=2.5)
    assert smc_eea0.cipher_algo == "EEA0"
    verdict = analyze_protocol_events([smc_eea0])
    assert verdict["malicious"] is True
    assert any("NULL_CIPHER_DOWNGRADE" in a for a in verdict["alerts"])


def test_dissect_5gs_nas_registration_reject_and_nea0_null_cipher():
    # 5GS Plain 5GMM: 7E (EPD) 00 (Plain) 44 (Registration Reject) 07 (5GMM cause #7)
    reg_rej = dissect_pdu_hex("7e004407", timestamp_s=0.5)
    assert reg_rej.layer == "NAS-5GS"
    assert reg_rej.message_type == "REGISTRATION_REJECT"
    assert reg_rej.authenticated is False
    assert reg_rej.reject_cause == 7

    # 5GS Integrity-protected SMC selecting NEA0: 7E 03 aabbccdd 00 | 7E 00 5D 02
    smc_nea0 = dissect_pdu_hex("7e03aabbccdd007e005d02", timestamp_s=1.0)
    assert smc_nea0.authenticated is True
    assert smc_nea0.cipher_algo == "NEA0"
    verdict = analyze_protocol_events([reg_rej, smc_nea0])
    assert verdict["malicious"] is True
    assert verdict["risk_score"] == 100


def test_dissect_gsm_rr_ciphering_mode_command_a5_0_vs_a5_3():
    # GSM RR PD=0x06, MsgType=0x35 (Ciphering Mode Command), 0x00 -> SC=0 (A5/0 disabled!)
    a5_0 = dissect_pdu_hex("063500", timestamp_s=3.0)
    assert a5_0.layer == "GSM-RR"
    assert a5_0.cipher_algo == "A5/0"
    assert analyze_protocol_events([a5_0])["malicious"] is True

    # 0x05 -> SC=1 (start ciphering), algo bits (0x05 >> 1) & 7 = 2 -> A5/3
    a5_3 = dissect_pdu_hex("063505", timestamp_s=3.0)
    assert a5_3.cipher_algo == "A5/3"
    assert analyze_protocol_events([a5_3])["malicious"] is False


def test_parse_tshark_json_packets_end_to_end():
    tshark_dump = [
        {"_source": {"layers": {"frame.time_relative": ["0.25"], "nas-eps_raw": ["074b07"]}}},
        {"_source": {"layers": {"frame.time_relative": ["0.80"], "nas-eps_raw": ["075501"]}}},
        {"_source": {"layers": {"frame.time_relative": ["1.40"], "gsm_a.dtap_raw": ["063500"]}}},
    ]
    events = parse_tshark_json_packets(tshark_dump)
    assert len(events) == 3
    verdict = analyze_protocol_events(events)
    assert verdict["malicious"] is True
    assert verdict["risk_score"] == 100


def test_cli_hex_pdu_and_fail_on_attack_exit_codes():
    analyzer = os.path.join(ROOT, "01-pcap-analysis", "rrc_nas_analyzer.py")
    attack_proc = subprocess.run(
        [sys.executable, analyzer, "--hex-pdu", "074b07", "075501", "063500", "--fail-on-attack"],
        capture_output=True,
        text=True,
    )
    assert attack_proc.returncode == 2
    parsed = json.loads(attack_proc.stdout)
    assert parsed["protocol_verdict"]["malicious"] is True

    benign_proc = subprocess.run(
        [sys.executable, analyzer, "--hex-pdu", "37deadbeef01075d21", "--fail-on-attack"],
        capture_output=True,
        text=True,
    )
    assert benign_proc.returncode == 0
    assert json.loads(benign_proc.stdout)["protocol_verdict"]["malicious"] is False


def test_cli_tshark_json_file_mode():
    analyzer = os.path.join(ROOT, "01-pcap-analysis", "rrc_nas_analyzer.py")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump([{"layers": {"frame.time_relative": "0.1", "raw_pdu_hex": "074b07"}}], tf)
        tpath = tf.name
    try:
        proc = subprocess.run(
            [sys.executable, analyzer, "--tshark-json", tpath, "--fail-on-attack"],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 2
    finally:
        os.unlink(tpath)


def test_invalid_pdu_hex_raises_value_error():
    for bad in ("", "0", "ZZZZ", "0102"):
        try:
            dissect_pdu_hex(bad)
            assert False, f"Expected ValueError for {bad!r}"
        except ValueError:
            pass
    seq = dissect_pdu_sequence(["075501", "063500"], step_seconds=0.25)
    assert [e.timestamp_s for e in seq] == [0.0, 0.25]
