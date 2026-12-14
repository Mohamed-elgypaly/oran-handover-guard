"""3GPP TS 24.301 (LTE EPS NAS), TS 24.501 (5GS NAS) & TS 44.018 (GSM RR) Binary PDU Dissector.

Decodes raw over-the-air hexadecimal signaling frames (and Wireshark `tshark -T json` dumps)
into normalized `ProtocolEvent` records for `analyze_protocol_events()`, without requiring external
C libraries or root packet-capture privileges.

Supported Wire Formats:
1. 3GPP TS 24.301 EPS Mobility Management (Protocol Discriminator `0x07`):
   - Plain NAS header (`security_header_type == 0x0`) vs Integrity-Protected (`0x1..0x4`, strips 6-byte MAC+SQN wrapper)
   - `0x44` Attach Reject (extracts EMM Cause IE)
   - `0x4B` Tracking Area Update (TAU) Reject (extracts EMM Cause IE)
   - `0x55` Identity Request (extracts Identity Type low nibble: `1=IMSI`, `2=IMEI`, `3=IMEISV`, `4=TMSI`, `6=GUTI`)
   - `0x5D` Security Mode Command (extracts Selected NAS Ciphering Algorithm bits `7..5`: `0=EEA0`, `1=128-EEA1`, `2=128-EEA2`, `3=128-EEA3`)
2. 3GPP TS 24.501 5GS Mobility Management (Extended Protocol Discriminator `0x7E`):
   - Plain 5GMM (`security_header_type == 0x00`) vs Integrity-Protected (`0x01..0x04`, strips 7-byte wrapper)
   - `0x44` Registration Reject (extracts 5GMM Cause)
   - `0x5B` Identity Request (`1=SUCI/IMSI` when unauthenticated)
   - `0x5D` Security Mode Command (`0=NEA0`, `1=128-NEA1`, `2=128-NEA2`, `3=128-NEA3`)
3. 3GPP TS 44.018 GSM Radio Resource Management (Protocol Discriminator `0x06`):
   - `0x35` Ciphering Mode Command (bit `0` of Cipher Mode Setting octet: `0 = No ciphering / A5/0`, `1 = Start ciphering A5/x`)
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Iterable, List

ENGINE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "03-detection-engine"))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from handover_guard import ProtocolEvent  # noqa: E402

EPS_CIPHER_NAMES = {
    0: "EEA0",
    1: "128-EEA1",
    2: "128-EEA2",
    3: "128-EEA3",
}

NR_CIPHER_NAMES = {
    0: "NEA0",
    1: "128-NEA1",
    2: "128-NEA2",
    3: "128-NEA3",
}


def _clean_hex(hex_str: str) -> bytes:
    cleaned = hex_str.strip().replace(" ", "").replace(":", "").replace("-", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise ValueError(f"Invalid hex PDU string: {hex_str!r}")
    return bytes.fromhex(cleaned)


def dissect_pdu_hex(hex_str: str, timestamp_s: float = 0.0) -> ProtocolEvent:
    """Dissect a single 3GPP NAS (4G/5G) or GSM RR hexadecimal PDU into a `ProtocolEvent`."""
    raw = _clean_hex(hex_str)
    if len(raw) < 2:
        raise ValueError("PDU too short (< 2 octets)")

    first = raw[0]

    # --- 1. 3GPP TS 24.501 5GS NAS (Extended Protocol Discriminator 0x7E) ---
    if first == 0x7E:
        if len(raw) < 3:
            raise ValueError("Truncated 5GS NAS header")
        sec_hdr = raw[1] & 0x0F
        authenticated = sec_hdr in {1, 2, 3, 4}
        payload = raw
        if authenticated:
            # 5GS security protected NAS header: EPD(1) + SecHdr(1) + MAC(4) + SQN(1) = 7 octets wrapping plain 5GMM
            if len(raw) < 10 or raw[7] != 0x7E:
                raise ValueError("Truncated or encrypted-only 5GS security-protected NAS PDU")
            payload = raw[7:]

        msg_type = payload[2]
        if msg_type == 0x44:  # 5GMM Registration Reject
            cause = payload[3] if len(payload) > 3 else None
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-5GS",
                message_type="REGISTRATION_REJECT",
                authenticated=authenticated,
                reject_cause=cause,
            )
        if msg_type == 0x5B:  # 5GMM Identity Request
            id_type = (payload[3] & 0x07) if len(payload) > 3 else 0
            mname = "IDENTITY_REQUEST_IMSI" if id_type == 1 else f"IDENTITY_REQUEST_TYPE_{id_type}"
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-5GS",
                message_type=mname,
                authenticated=authenticated,
            )
        if msg_type == 0x5D:  # 5GMM Security Mode Command
            algo_code = ((payload[3] >> 4) & 0x07) if len(payload) > 3 else 0
            cipher = NR_CIPHER_NAMES.get(algo_code, f"NEA_{algo_code}")
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-5GS",
                message_type="SECURITY_MODE_COMMAND",
                authenticated=authenticated,
                cipher_algo=cipher,
            )
        return ProtocolEvent(
            timestamp_s=timestamp_s,
            layer="NAS-5GS",
            message_type=f"5GMM_0x{msg_type:02X}",
            authenticated=authenticated,
        )

    pd = first & 0x0F

    # --- 2. 3GPP TS 44.018 GSM Radio Resource (Protocol Discriminator 0x06) ---
    if pd == 0x06:
        msg_type = raw[1]
        if msg_type == 0x35:  # Ciphering Mode Command
            if len(raw) < 3:
                raise ValueError("Truncated GSM RR Ciphering Mode Command")
            sc_bit = raw[2] & 0x01
            algo_bits = (raw[2] >> 1) & 0x07
            cipher = "A5/0" if sc_bit == 0 else f"A5/{algo_bits + 1}"
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="GSM-RR",
                message_type="SECURITY_MODE_COMMAND",
                authenticated=False,
                cipher_algo=cipher,
            )
        return ProtocolEvent(
            timestamp_s=timestamp_s,
            layer="GSM-RR",
            message_type=f"GSM_RR_0x{msg_type:02X}",
            authenticated=False,
        )

    # --- 3. 3GPP TS 24.301 LTE EPS Mobility Management (Protocol Discriminator 0x07) ---
    if pd == 0x07:
        sec_hdr = (first >> 4) & 0x0F
        authenticated = sec_hdr in {1, 2, 3, 4}
        payload = raw
        if authenticated:
            # Integrity-protected EPS NAS header: 1 octet (SecHdr+PD) + 4 octets MAC + 1 octet SQN = 6 octets
            if len(raw) < 8:
                raise ValueError("Truncated security-protected EPS NAS PDU")
            payload = raw[6:]

        msg_type = payload[1]
        if msg_type == 0x4B:  # Tracking Area Update Reject
            cause = payload[2] if len(payload) > 2 else None
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-EPS",
                message_type="TAU_REJECT",
                authenticated=authenticated,
                reject_cause=cause,
            )
        if msg_type == 0x44:  # Attach Reject
            cause = payload[2] if len(payload) > 2 else None
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-EPS",
                message_type="ATTACH_REJECT",
                authenticated=authenticated,
                reject_cause=cause,
            )
        if msg_type == 0x55:  # Identity Request
            id_type = (payload[2] & 0x07) if len(payload) > 2 else 0
            # TS 24.301 §9.9.3.17: 1=IMSI, 2=IMEI, 3=IMEISV, 4=TMSI, 6=GUTI
            mname = "IDENTITY_REQUEST_IMSI" if id_type == 1 else f"IDENTITY_REQUEST_TYPE_{id_type}"
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-EPS",
                message_type=mname,
                authenticated=authenticated,
            )
        if msg_type == 0x5D:  # Security Mode Command
            if len(payload) < 3:
                raise ValueError("Truncated EPS Security Mode Command")
            # TS 24.301 §9.9.3.25: bits 7..5 encode Type of ciphering algorithm
            cipher_code = (payload[2] >> 4) & 0x07
            cipher = EPS_CIPHER_NAMES.get(cipher_code, f"EEA_{cipher_code}")
            return ProtocolEvent(
                timestamp_s=timestamp_s,
                layer="NAS-EPS",
                message_type="SECURITY_MODE_COMMAND",
                authenticated=authenticated,
                cipher_algo=cipher,
            )
        return ProtocolEvent(
            timestamp_s=timestamp_s,
            layer="NAS-EPS",
            message_type=f"EMM_0x{msg_type:02X}",
            authenticated=authenticated,
        )

    raise ValueError(f"Unsupported 3GPP Protocol Discriminator 0x{pd:02X} in octet 0x{first:02X}")


def dissect_pdu_sequence(hex_frames: Iterable[str], step_seconds: float = 0.5) -> List[ProtocolEvent]:
    """Dissect an ordered sequence of hex PDUs with synthetic or incremental timestamps."""
    events: List[ProtocolEvent] = []
    for idx, frame in enumerate(hex_frames):
        events.append(dissect_pdu_hex(frame, timestamp_s=round(idx * step_seconds, 3)))
    return events


def parse_tshark_json_packets(packets: List[Dict[str, Any]]) -> List[ProtocolEvent]:
    """Extract `ProtocolEvent` records from `tshark -T json` packet objects.

    Looks for raw hex fields (`nas-eps_raw`, `gsm_a.dtap_raw`, `raw_pdu_hex`) or
    decoded Wireshark `layers` dictionaries (`nas-eps`, `frame.time_relative`).
    """
    events: List[ProtocolEvent] = []
    for idx, pkt in enumerate(packets):
        layers = pkt.get("_source", {}).get("layers", pkt.get("layers", pkt))
        ts_raw = layers.get("frame.time_relative", idx * 0.5)
        if isinstance(ts_raw, list):
            ts_raw = ts_raw[0]
        try:
            ts = float(ts_raw)
        except (TypeError, ValueError):
            ts = idx * 0.5

        raw_hex = (
            layers.get("raw_pdu_hex")
            or layers.get("nas-eps_raw")
            or layers.get("gsm_a.dtap_raw")
        )
        if isinstance(raw_hex, list):
            raw_hex = raw_hex[0]
        if isinstance(raw_hex, str) and raw_hex.strip():
            events.append(dissect_pdu_hex(raw_hex, timestamp_s=ts))
    return events


def load_tshark_json_file(path: str) -> List[ProtocolEvent]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("Expected top-level JSON array from `tshark -T json`")
    return parse_tshark_json_packets(data)
