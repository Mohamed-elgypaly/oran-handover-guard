"""Deterministic 4G/5G Radio & RRC/NAS Trace Simulator (Zero-Hardware Virtual RAN Lab).

Generates two reproducible telemetry scenarios:
1. `generate_benign_vehicular_trace()`: Smooth vehicular motion from Serving Cell `PCI 101`
   toward Neighbor Cell `PCI 120` (2.5 km East), showing gradual RSRP transition, consistent
   Timing Advance progression, and correlated neighbor measurements.
2. `generate_pci_overshadowing_attack_trace()`: Connected-mode `StingRay` / Fake Base Station
   attack spoofing `PCI 120` at `-54 dBm` right next to a stationary UE (`TA=1`, ~100m from
   `PCI 101`), followed by an RLF -> 2G downgrade sequence.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Dict, List

ENGINE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "03-detection-engine"))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from handover_guard import CellTower, MeasurementSample, ProtocolEvent  # noqa: E402


def default_topology() -> Dict[int, CellTower]:
    return {
        101: CellTower(pci=101, earfcn=1850, x_m=0.0, y_m=0.0, tx_power_dbm=43.0),
        120: CellTower(pci=120, earfcn=1850, x_m=2800.0, y_m=0.0, tx_power_dbm=43.0),
        135: CellTower(pci=135, earfcn=1850, x_m=1400.0, y_m=1800.0, tx_power_dbm=43.0),
    }


def generate_benign_vehicular_trace() -> List[MeasurementSample]:
    """Legitimate user driving East from PCI 101 (0m) toward PCI 120 (2800m)."""
    return [
        MeasurementSample(0.0, 101, -72.0, timing_advance=2, neighbor_rsrp_dbm={120: -98.0, 135: -94.0}),
        MeasurementSample(5.0, 101, -78.0, timing_advance=8, neighbor_rsrp_dbm={120: -91.0, 135: -91.0}),
        MeasurementSample(10.0, 101, -84.0, timing_advance=15, neighbor_rsrp_dbm={120: -85.0, 135: -89.0}),
        MeasurementSample(15.0, 101, -89.0, timing_advance=22, neighbor_rsrp_dbm={120: -81.0, 135: -88.5}),
    ]


def generate_pci_overshadowing_attack_trace() -> Dict[str, object]:
    """Stationary UE near PCI 101 (TA=1, ~100m) hit by a nearby StingRay spoofing PCI 120."""
    measurements = [
        MeasurementSample(0.0, 101, -68.0, timing_advance=1, neighbor_rsrp_dbm={120: -102.0, 135: -96.0}),
        MeasurementSample(1.0, 101, -68.5, timing_advance=1, neighbor_rsrp_dbm={120: -101.5, 135: -95.8}),
        # StingRay powers on next to victim spoofing PCI 120 at -54 dBm (+47.5 dB jump in 0.5s!)
        MeasurementSample(1.5, 101, -69.0, timing_advance=1, neighbor_rsrp_dbm={120: -54.0, 135: -96.1}),
    ]
    protocol_events = [
        ProtocolEvent(1.6, "RRC", "RLF", authenticated=True),
        ProtocolEvent(2.1, "NAS", "TAU_REJECT", authenticated=False, reject_cause=7, tac=9999),
        ProtocolEvent(2.8, "RRC", "RAT_DOWNGRADE_2G", authenticated=False),
        ProtocolEvent(3.2, "NAS", "IDENTITY_REQUEST_IMSI", authenticated=False),
        ProtocolEvent(3.5, "RRC", "SECURITY_MODE_COMMAND", authenticated=False, cipher_algo="A5/0"),
    ]
    return {"measurements": measurements, "protocol_events": protocol_events}


if __name__ == "__main__":
    attack = generate_pci_overshadowing_attack_trace()
    summary = {
        "benign_samples": len(generate_benign_vehicular_trace()),
        "attack_measurement_samples": len(attack["measurements"]),
        "attack_protocol_events": len(attack["protocol_events"]),
    }
    print(json.dumps(summary, indent=2))
