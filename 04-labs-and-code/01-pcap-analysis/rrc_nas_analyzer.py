#!/usr/bin/env python3
"""CLI RRC/NAS, Binary 3GPP PDU & MeasurementReport Trace Analyzer (v1.1.0).

Supports three analysis modes:
1. Built-in Virtual RAN Lab Demo (`python3 rrc_nas_analyzer.py`)
2. Structured JSON trace audit (`python3 rrc_nas_analyzer.py --trace trace.json`)
3. Raw 3GPP TS 24.301 / 24.501 / 44.018 hex PDU & `tshark -T json` dissector:
   - `python3 rrc_nas_analyzer.py --hex-pdu 074b07 075501 063500 --fail-on-attack`
   - `python3 rrc_nas_analyzer.py --tshark-json capture.json --fail-on-attack`
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

THIS_DIR = os.path.abspath(os.path.dirname(__file__))
BASE_DIR = os.path.abspath(os.path.join(THIS_DIR, ".."))
for sub in (THIS_DIR, os.path.join(BASE_DIR, "03-detection-engine"), os.path.join(BASE_DIR, "02-virtual-ran-lab")):
    if sub not in sys.path:
        sys.path.insert(0, sub)

from handover_guard import (  # noqa: E402
    MeasurementSample,
    PhysicsHandoverGuard,
    ProtocolEvent,
    analyze_protocol_events,
)
from nas_pdu_dissector import (  # noqa: E402
    dissect_pdu_sequence,
    load_tshark_json_file,
)
from simulate_traces import (  # noqa: E402
    default_topology,
    generate_benign_vehicular_trace,
    generate_pci_overshadowing_attack_trace,
)


def run_demo() -> int:
    topo = default_topology()

    print("=== 1. BENIGN VEHICULAR HANDOVER SCENARIO (PCI 101 -> PCI 120) ===")
    guard_benign = PhysicsHandoverGuard(topo)
    for sample in generate_benign_vehicular_trace():
        verdict = guard_benign.evaluate_measurement(sample)
        print(
            f"  t={sample.timestamp_s:4.1f}s | TA={sample.timing_advance:2d} | "
            f"A3={str(verdict.event_a3_triggered):5s} | allow_ho={str(verdict.allow_handover):5s} | "
            f"risk={verdict.risk_score:3d} | target_pci={verdict.target_pci}"
        )

    print("\n=== 2. STINGRAY PCI-120 OVERSHADOWING + RLF / 2G BIDDING-DOWN ATTACK ===")
    guard_attack = PhysicsHandoverGuard(topo)
    attack = generate_pci_overshadowing_attack_trace()
    for sample in attack["measurements"]:
        verdict = guard_attack.evaluate_measurement(sample)
        print(
            f"  t={sample.timestamp_s:4.1f}s | TA={sample.timing_advance:2d} | "
            f"A3={str(verdict.event_a3_triggered):5s} | allow_ho={str(verdict.allow_handover):5s} | "
            f"risk={verdict.risk_score:3d}"
        )
        for alert in verdict.alerts:
            print(f"    [ALERT] {alert}")

    proto_verdict = analyze_protocol_events(attack["protocol_events"])
    print(f"\n  Protocol FSM Verdict: malicious={proto_verdict['malicious']} (risk={proto_verdict['risk_score']})")
    for alert in proto_verdict["alerts"]:
        print(f"    [FSM ALERT] {alert}")
    return 0


def run_json_file(path: str, fail_on_attack: bool = False) -> int:
    with open(path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    guard = PhysicsHandoverGuard(default_topology())
    samples = [MeasurementSample(**s) for s in payload.get("measurements", [])]
    events = [ProtocolEvent(**e) for e in payload.get("protocol_events", [])]
    m_verdicts = [guard.evaluate_measurement(s) for s in samples]
    p_verdict = analyze_protocol_events(events)
    out = {
        "measurement_verdicts": [v.__dict__ for v in m_verdicts],
        "protocol_verdict": p_verdict,
    }
    print(json.dumps(out, indent=2))
    attack_detected = bool(p_verdict["malicious"]) or any(
        v.event_a3_triggered and not v.allow_handover for v in m_verdicts
    )
    return 2 if (fail_on_attack and attack_detected) else 0


def run_dissected_events(events: List[ProtocolEvent], fail_on_attack: bool = False) -> int:
    verdict = analyze_protocol_events(events)
    out = {
        "decoded_events": [ev.__dict__ for ev in events],
        "protocol_verdict": verdict,
    }
    print(json.dumps(out, indent=2))
    return 2 if (fail_on_attack and bool(verdict["malicious"])) else 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="4G/5G/O-RAN Handover & 3GPP Binary NAS/RR Trace Analyzer")
    ap.add_argument("--trace", help="Path to JSON RRC/NAS & MeasurementReport trace file")
    ap.add_argument(
        "--hex-pdu",
        nargs="+",
        metavar="HEX",
        help="One or more raw 3GPP NAS-EPS / NAS-5GS / GSM-RR hex PDUs to dissect and evaluate",
    )
    ap.add_argument("--tshark-json", help="Path to `tshark -T json` packet export file")
    ap.add_argument(
        "--fail-on-attack",
        action="store_true",
        help="Exit with status code 2 if an active handover hijack or protocol downgrade is detected",
    )
    args = ap.parse_args(argv)
    if args.hex_pdu:
        return run_dissected_events(dissect_pdu_sequence(args.hex_pdu), fail_on_attack=args.fail_on_attack)
    if args.tshark_json:
        return run_dissected_events(load_tshark_json_file(args.tshark_json), fail_on_attack=args.fail_on_attack)
    if args.trace:
        return run_json_file(args.trace, fail_on_attack=args.fail_on_attack)
    return run_demo()


if __name__ == "__main__":
    raise SystemExit(main())
