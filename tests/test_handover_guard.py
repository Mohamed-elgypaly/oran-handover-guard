import os
import sys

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
from simulate_traces import (  # noqa: E402
    default_topology,
    generate_benign_vehicular_trace,
    generate_pci_overshadowing_attack_trace,
)


def test_event_a3_entering_condition():
    # Ms=-89, Off=3, Hys=1 -> requires Mn - 1 > -86 => Mn > -85
    assert check_event_a3(-89.0, -81.0, offset_db=3.0, hysteresis_db=1.0) is True
    assert check_event_a3(-89.0, -85.5, offset_db=3.0, hysteresis_db=1.0) is False


def test_benign_vehicular_handover_is_approved_with_zero_alerts():
    guard = PhysicsHandoverGuard(default_topology())
    decisions = [guard.evaluate_measurement(s) for s in generate_benign_vehicular_trace()]

    # Final sample crosses Event A3 smoothly at plausible TA=22 (~1.7 km from serving cell)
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
