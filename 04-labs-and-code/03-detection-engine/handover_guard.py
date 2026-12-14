"""3GPP Event A3 & O-RAN Physics-Informed + Protocol-State Handover Guard.

Detects Fake Base Stations (StingRay / IMSI Catchers / PCI-Spoofing Relays) across:
1. Idle-Mode Bidding-Down (`TAU/Attach Reject` pre-authentication downgrade to 2G,
   plaintext `IMSI` Identity Request, or null cipher `A5/0` / `EEA0` / `NEA0`).
2. Connected-Mode `Event A3` Handover Hijacking (`PCI` overshadowing) using three
   physical-layer invariants before approving an X2/Xn handover:
   - Timing Advance (`TA`) distance vs Free-Space/Urban-Macro neighbor RSRP upper bound
   - Signal gradient (`dRSRP / dt`) physical Doppler/mobility bound
   - Spatial correlation across surrounding neighbor cell measurements
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Dict, List, Optional


# 1 LTE Timing Advance (TA) unit (Ts = 16 * Tc) corresponds to ~78.12 meters one-way.
LTE_TA_METERS = 78.125


@dataclass(frozen=True)
class CellTower:
    pci: int
    earfcn: int
    x_m: float
    y_m: float
    tx_power_dbm: float = 43.0  # Standard macro/micro eNB EIRP (dBm)


@dataclass(frozen=True)
class MeasurementSample:
    timestamp_s: float
    serving_pci: int
    serving_rsrp_dbm: float
    timing_advance: int
    neighbor_rsrp_dbm: Dict[int, float]
    a3_offset_db: float = 3.0
    hysteresis_db: float = 1.0


@dataclass(frozen=True)
class ProtocolEvent:
    timestamp_s: float
    layer: str  # "RRC" or "NAS"
    message_type: str  # e.g. "SIB1", "TAU_REJECT", "IDENTITY_REQUEST_IMSI", "SECURITY_MODE_COMMAND", "RLF", "RAT_DOWNGRADE_2G"
    authenticated: bool = False
    cipher_algo: Optional[str] = None
    reject_cause: Optional[int] = None
    tac: Optional[int] = None


@dataclass
class GuardDecision:
    target_pci: Optional[int]
    event_a3_triggered: bool
    allow_handover: bool
    risk_score: int
    alerts: List[str] = field(default_factory=list)


def check_event_a3(
    serving_rsrp_dbm: float,
    neighbor_rsrp_dbm: float,
    offset_db: float = 3.0,
    hysteresis_db: float = 1.0,
) -> bool:
    """3GPP TS 36.331 / 38.331 Event A3 entering condition (simplified Ofs=Ofn=Ocs=Ocn=0):
    Mn - Hys > Ms + Off  <=>  Mn > Ms + Off + Hys.
    """
    return (neighbor_rsrp_dbm - hysteresis_db) > (serving_rsrp_dbm + offset_db)


def expected_max_rsrp_dbm(distance_m: float, tx_power_dbm: float = 43.0) -> float:
    """Optimistic Line-of-Sight upper bound on 3GPP per-Resource-Element RSRP at `distance_m`.

    In 20 MHz LTE/NR (100 PRBs = 1,200 subcarriers), per-RE reference power is ~30.8 dB below
    total carrier Tx power (`43 dBm - 30.8 dB + ~13 dBi directional sector gain ≈ 25.2 dBm/RE`).
    Combined with 2.1 GHz Free-Space Path Loss (`98.9 + 20*log10(d_km)`), a cell 2.6 km away
    cannot physically deliver -54 dBm RSRP, whereas legitimate vehicular approaches stay well
    below this LoS ceiling.
    """
    d_km = max(distance_m, 20.0) / 1000.0
    effective_re_eirp_dbm = tx_power_dbm - 30.8 + 13.0
    fspl_db = 98.9 + 20.0 * math.log10(d_km)
    return effective_re_eirp_dbm - fspl_db


class PhysicsHandoverGuard:
    """Network-side / O-RAN Security xApp Handover Guard."""

    def __init__(
        self,
        known_cells: Dict[int, CellTower],
        max_gradient_db_per_sec: float = 12.0,
        physics_margin_db: float = 10.0,
    ) -> None:
        self.known_cells = dict(known_cells)
        self.max_gradient_db_per_sec = max_gradient_db_per_sec
        self.physics_margin_db = physics_margin_db
        self._prev_sample: Optional[MeasurementSample] = None

    def evaluate_measurement(self, sample: MeasurementSample) -> GuardDecision:
        alerts: List[str] = []
        risk = 0

        # Identify strongest neighbor that satisfies Event A3
        best_pci: Optional[int] = None
        best_rsrp = -999.0
        for npci, nrsrp in sample.neighbor_rsrp_dbm.items():
            if nrsrp > best_rsrp:
                best_rsrp = nrsrp
                best_pci = npci

        a3 = False
        if best_pci is not None:
            a3 = check_event_a3(
                sample.serving_rsrp_dbm,
                best_rsrp,
                offset_db=sample.a3_offset_db,
                hysteresis_db=sample.hysteresis_db,
            )

        if best_pci is not None and a3:
            serving_cell = self.known_cells.get(sample.serving_pci)
            target_cell = self.known_cells.get(best_pci)

            if target_cell is None:
                risk += 70
                alerts.append(f"UNKNOWN_PCI: Target PCI {best_pci} is not in registered neighbor topology")
            elif serving_cell is not None:
                # 1. Timing Advance vs Inter-Site Distance Physics Invariant
                inter_site_m = math.hypot(
                    target_cell.x_m - serving_cell.x_m,
                    target_cell.y_m - serving_cell.y_m,
                )
                ue_radius_from_serving_m = max(0, sample.timing_advance) * LTE_TA_METERS + LTE_TA_METERS
                # Triangle inequality: minimum possible distance from UE to real target tower
                min_dist_to_target_m = max(20.0, inter_site_m - ue_radius_from_serving_m)
                max_plausible_rsrp = expected_max_rsrp_dbm(min_dist_to_target_m, target_cell.tx_power_dbm)

                if best_rsrp > (max_plausible_rsrp + self.physics_margin_db):
                    risk += 50
                    alerts.append(
                        f"TA_DISTANCE_CONTRADICTION: PCI {best_pci} reported at {best_rsrp:.1f} dBm, "
                        f"but TA={sample.timing_advance} (~{ue_radius_from_serving_m:.0f}m from PCI {sample.serving_pci}) "
                        f"places genuine PCI {best_pci} >= {min_dist_to_target_m:.0f}m away "
                        f"(physical max ~{max_plausible_rsrp:.1f} dBm)"
                    )

            # 2. Signal Gradient Invariant (dRSRP / dt)
            if self._prev_sample is not None and best_pci in self._prev_sample.neighbor_rsrp_dbm:
                dt = sample.timestamp_s - self._prev_sample.timestamp_s
                if dt > 0:
                    prev_rsrp = self._prev_sample.neighbor_rsrp_dbm[best_pci]
                    delta_db = best_rsrp - prev_rsrp
                    grad = delta_db / dt
                    if delta_db >= 12.0 and grad > self.max_gradient_db_per_sec:
                        risk += 35
                        alerts.append(
                            f"UNPHYSICAL_SIGNAL_SPIKE: PCI {best_pci} jumped +{delta_db:.1f} dB in {dt:.2f}s "
                            f"({grad:.1f} dB/s > {self.max_gradient_db_per_sec:.1f} dB/s limit)"
                        )

                    # 3. Spatial Correlation Anomaly across other neighbors
                    other_deltas = [
                        abs(sample.neighbor_rsrp_dbm[p] - self._prev_sample.neighbor_rsrp_dbm[p])
                        for p in sample.neighbor_rsrp_dbm
                        if p != best_pci and p in self._prev_sample.neighbor_rsrp_dbm
                    ]
                    if delta_db >= 15.0 and other_deltas and max(other_deltas) <= 2.5:
                        risk += 25
                        alerts.append(
                            f"SPATIAL_CORRELATION_ANOMALY: PCI {best_pci} surged +{delta_db:.1f} dB "
                            f"while {len(other_deltas)} surrounding cells remained static (max delta {max(other_deltas):.1f} dB)"
                        )

        self._prev_sample = sample
        allow = a3 and (risk < 50)
        return GuardDecision(
            target_pci=best_pci if a3 else None,
            event_a3_triggered=a3,
            allow_handover=allow,
            risk_score=min(100, risk),
            alerts=alerts,
        )


def analyze_protocol_events(events: List[ProtocolEvent]) -> Dict[str, object]:
    """UE/Network RRC & NAS State-Machine Detector for Idle Bidding-Down and RLF Traps."""
    alerts: List[str] = []
    risk = 0
    saw_preauth_reject = False
    saw_rlf = False

    # fatal downgrade causes commonly abused by StingRay / IMSI catchers (#7 EPS not allowed, #8, #11, #14)
    bidding_down_causes = {3, 6, 7, 8, 11, 12, 13, 14, 15}

    for ev in events:
        mtype = ev.message_type.upper()
        if mtype in {"TAU_REJECT", "ATTACH_REJECT", "REGISTRATION_REJECT"} and not ev.authenticated:
            saw_preauth_reject = True
            risk += 55
            cause_note = f" (cause #{ev.reject_cause})" if ev.reject_cause in bidding_down_causes else ""
            alerts.append(f"PRE_AUTH_NAS_REJECT: Unauthenticated {mtype}{cause_note} at t={ev.timestamp_s:.1f}s")

        elif mtype == "IDENTITY_REQUEST_IMSI" and not ev.authenticated:
            risk += 45
            alerts.append(f"PLAINTEXT_IMSI_PROBE: Unauthenticated IMSI Identity Request at t={ev.timestamp_s:.1f}s")

        elif mtype == "SECURITY_MODE_COMMAND" and (ev.cipher_algo or "").upper() in {"A5/0", "EEA0", "NEA0", "GEA0"}:
            risk += 60
            alerts.append(f"NULL_CIPHER_DOWNGRADE: Null encryption {ev.cipher_algo} requested at t={ev.timestamp_s:.1f}s")

        elif mtype == "RLF":
            saw_rlf = True

        elif mtype == "RAT_DOWNGRADE_2G":
            if saw_preauth_reject or saw_rlf:
                risk += 45
                alerts.append(
                    f"MULTI_STAGE_2G_CAPTURE: Forced fallback to 2G following "
                    f"{'pre-auth NAS reject' if saw_preauth_reject else 'Radio Link Failure (RLF)'} at t={ev.timestamp_s:.1f}s"
                )

    return {
        "malicious": risk >= 50,
        "risk_score": min(100, risk),
        "alerts": alerts,
    }
