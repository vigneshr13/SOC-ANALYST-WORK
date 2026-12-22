#!/usr/bin/env python3
"""
Phase 1 / Task 1 / Activity 3 - Network Traffic Anomaly Visualization
Beacon Detection Analysis Script

Parses TShark field exports, Zeek conn.log, and Suricata EVE JSON
to identify C2 beaconing patterns in captured network traffic.

Lab Environment:
  Ubuntu  10.10.10.10 (sensor)
  Windows 10.10.10.20 (target)
  Kali    10.10.10.30 (attacker)
"""

import json
import re
import statistics
from datetime import datetime, timezone
from collections import defaultdict
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Parse TShark beacon_analysis.txt
# ---------------------------------------------------------------------------
def parse_tshark(path: str) -> list[dict]:
    """Parse tab-separated TShark field export.
    Columns: frame_number  timestamp  src_ip  dst_ip  dst_port  syn_flag  frame_len
    """
    records = []
    frame_num = 0
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 6:
                continue
            frame_num += 1
            ts_raw = parts[0]
            # Parse ISO-ish timestamp from TShark
            try:
                ts = datetime.fromisoformat(ts_raw.replace("+0000", "+00:00"))
            except ValueError:
                ts = datetime.strptime(ts_raw[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(
                    tzinfo=timezone.utc
                )
            records.append({
                "frame": frame_num,
                "timestamp": ts,
                "src_ip": parts[1],
                "dst_ip": parts[2],
                "dst_port": int(parts[3]),
                "syn": parts[4] == "True",
                "frame_len": int(parts[5]),
            })
    return records


# ---------------------------------------------------------------------------
# 2. Parse Zeek conn.log
# ---------------------------------------------------------------------------
def parse_zeek(path: str) -> list[dict]:
    """Parse Zeek tab-separated conn.log, skipping comment lines."""
    records = []
    fields = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            vals = line.split("\t")
            rec = dict(zip(fields, vals))
            rec["ts_epoch"] = float(rec["ts"])
            rec["ts_dt"] = datetime.fromtimestamp(float(rec["ts"]), tz=timezone.utc)
            rec["orig_pkts"] = int(rec.get("orig_pkts", 0))
            rec["resp_pkts"] = int(rec.get("resp_pkts", 0))
            rec["orig_bytes"] = int(rec.get("orig_bytes", 0))
            rec["resp_bytes"] = int(rec.get("resp_bytes", 0))
            records.append(rec)
    return records


# ---------------------------------------------------------------------------
# 3. Parse Suricata eve.json
# ---------------------------------------------------------------------------
def parse_suricata(path: str) -> list[dict]:
    """Parse Suricata EVE JSON (one object per line), keep flow events."""
    records = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("event_type") == "flow":
                records.append(obj)
    return records


# ---------------------------------------------------------------------------
# 4. Beacon interval analysis
# ---------------------------------------------------------------------------
def analyse_intervals(records: list[dict]) -> dict:
    """Compute inter-burst intervals from TShark records.
    Beaconing script sends bursts of 5 SYN packets ~1 s apart,
    with ~30 s between bursts.
    """
    # Group by burst: packets within 5 s of each other belong to one burst
    bursts = []
    current_burst = [records[0]]
    for r in records[1:]:
        gap = (r["timestamp"] - current_burst[-1]["timestamp"]).total_seconds()
        if gap > 10:  # new burst
            bursts.append(current_burst)
            current_burst = [r]
        else:
            current_burst.append(r)
    bursts.append(current_burst)

    burst_starts = [b[0]["timestamp"] for b in bursts]
    inter_burst = []
    for i in range(1, len(burst_starts)):
        inter_burst.append(
            (burst_starts[i] - burst_starts[i - 1]).total_seconds()
        )

    result = {
        "total_packets": len(records),
        "num_bursts": len(bursts),
        "packets_per_burst": [len(b) for b in bursts],
        "inter_burst_intervals": inter_burst,
    }
    if inter_burst:
        result["mean_interval"] = statistics.mean(inter_burst)
        result["stdev_interval"] = (
            statistics.stdev(inter_burst) if len(inter_burst) > 1 else 0.0
        )
        result["min_interval"] = min(inter_burst)
        result["max_interval"] = max(inter_burst)
        result["jitter_pct"] = (
            (result["stdev_interval"] / result["mean_interval"]) * 100
            if result["mean_interval"]
            else 0
        )
    return result


# ---------------------------------------------------------------------------
# 5. Cross-tool correlation
# ---------------------------------------------------------------------------
def correlate(tshark_recs, zeek_recs, suri_recs) -> dict:
    """Cross-reference findings across the three tools."""
    unique_src = set(r["src_ip"] for r in tshark_recs)
    unique_dst = set(r["dst_ip"] for r in tshark_recs)
    zeek_states = defaultdict(int)
    for z in zeek_recs:
        zeek_states[z.get("conn_state", "?")] += 1

    suri_tcp_states = defaultdict(int)
    suri_alerted = 0
    for s in suri_recs:
        tcp = s.get("tcp", {})
        suri_tcp_states[tcp.get("state", "unknown")] += 1
        if s.get("flow", {}).get("alerted"):
            suri_alerted += 1

    return {
        "source_ips": sorted(unique_src),
        "dest_ips": sorted(unique_dst),
        "zeek_conn_states": dict(zeek_states),
        "zeek_total_conns": len(zeek_recs),
        "suricata_flow_count": len(suri_recs),
        "suricata_tcp_states": dict(suri_tcp_states),
        "suricata_alerts_fired": suri_alerted,
    }


# ---------------------------------------------------------------------------
# 6. MITRE ATT&CK mapping
# ---------------------------------------------------------------------------
MITRE_MAPPING = {
    "T1071.001": "Application Layer Protocol: Web Protocols - "
                 "HTTP port 80 used for C2 beaconing",
    "T1573":     "Encrypted Channel - SYN-only pattern may indicate "
                 "covert channel or tunnelling attempt",
    "T1095":     "Non-Application Layer Protocol - Raw TCP SYN packets "
                 "without completing handshake",
    "T1571":     "Non-Standard Port - Although port 80 is standard, "
                 "traffic is not valid HTTP",
    "T1029":     "Scheduled Transfer - Regular 30-second beacon interval "
                 "indicates scheduled C2 callback",
    "T1041":     "Exfiltration Over C2 Channel - Beaconing pattern "
                 "consistent with data staging for exfiltration",
}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    base = Path(__file__).parent

    # Locate evidence files
    tshark_path = base / "beacon_analysis.txt"
    zeek_path = base / "zeek_conn.log"
    suri_path = base / "suricata_eve.json"

    for p in (tshark_path, zeek_path, suri_path):
        if not p.exists():
            print(f"[!] Missing evidence file: {p}")
            return

    # Parse
    tshark_recs = parse_tshark(str(tshark_path))
    zeek_recs = parse_zeek(str(zeek_path))
    suri_recs = parse_suricata(str(suri_path))

    print(f"[+] Parsed {len(tshark_recs)} TShark records")
    print(f"[+] Parsed {len(zeek_recs)} Zeek connections")
    print(f"[+] Parsed {len(suri_recs)} Suricata flow events")

    # Analyse beaconing
    intervals = analyse_intervals(tshark_recs)
    print(f"\n=== Beacon Interval Analysis ===")
    print(f"  Total packets     : {intervals['total_packets']}")
    print(f"  Burst count       : {intervals['num_bursts']}")
    print(f"  Packets per burst : {intervals['packets_per_burst']}")
    if "mean_interval" in intervals:
        print(f"  Mean interval     : {intervals['mean_interval']:.2f} s")
        print(f"  Std deviation     : {intervals['stdev_interval']:.2f} s")
        print(f"  Jitter            : {intervals['jitter_pct']:.1f}%")
        print(f"  Range             : {intervals['min_interval']:.2f} - "
              f"{intervals['max_interval']:.2f} s")

    # Cross-tool correlation
    corr = correlate(tshark_recs, zeek_recs, suri_recs)
    print(f"\n=== Cross-Tool Correlation ===")
    print(f"  Source IPs        : {corr['source_ips']}")
    print(f"  Dest IPs          : {corr['dest_ips']}")
    print(f"  Zeek states       : {corr['zeek_conn_states']}")
    print(f"  Suricata states   : {corr['suricata_tcp_states']}")
    print(f"  Suricata alerts   : {corr['suricata_alerts_fired']}")

    # MITRE mapping
    print(f"\n=== MITRE ATT&CK Mapping ===")
    for tid, desc in MITRE_MAPPING.items():
        print(f"  {tid}: {desc}")

    # Capture duration
    first_ts = tshark_recs[0]["timestamp"]
    last_ts = tshark_recs[-1]["timestamp"]
    duration = (last_ts - first_ts).total_seconds()
    print(f"\n=== Capture Summary ===")
    print(f"  First packet : {first_ts.isoformat()}")
    print(f"  Last packet  : {last_ts.isoformat()}")
    print(f"  Duration     : {duration:.1f} seconds ({duration/60:.1f} min)")
    print(f"  Beacon rate  : {len(tshark_recs) / (duration/60):.1f} pkts/min")


if __name__ == "__main__":
    main()
