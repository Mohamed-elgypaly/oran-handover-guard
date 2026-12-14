#!/usr/bin/env python3
"""CLI RRC/NAS & MeasurementReport Trace Analyzer (Stage 2 & Stage 5 Lab Tool).

Reads a JSON trace file (or runs the built-in benign vs StingRay PCI-spoofing lab demo)
and outputs step-by-step Event A3 + O-RAN Physics Guard + RRC/NAS FSM verdicts.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for sub in ("03-detection-engine", "02-virtual-ran-lab"):
    p = os.path.join(BASE_DIR, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from handover_guard import (  # noqa: E402
    MeasurementSample,
    PhysicsHandoverGuard,
    ProtocolEvent,
    analyze_protocol_events,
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


def run_json_file(path: str) -> int:
    payload = json.load(open(path, "r", encoding="utf-8"))
    guard = PhysicsHandoverGuard(default_topology())
    samples = [MeasurementSample(**s) for s in payload.get("measurements", [])]
    events = [ProtocolEvent(**e) for e in payload.get("protocol_events", [])]
    out = {
        "measurement_verdicts": [guard.evaluate_measurement(s).__dict__ for s in samples],
        "protocol_verdict": analyze_protocol_events(events),
    }
    print(json.dumps(out, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="4G/5G/O-RAN Handover & Fake Base Station Trace Analyzer")
    ap.add_argument("--trace", help="Optional path to JSON RRC/NAS & MeasurementReport trace file")
    args = ap.parse_args()
    if args.trace:
        return run_json_file(args.trace)
    return run_demo()


if __name__ == "__main__":
    raise SystemExit(main())
