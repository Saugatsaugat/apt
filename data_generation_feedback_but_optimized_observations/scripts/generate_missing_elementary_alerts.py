import csv
import datetime
import ipaddress
import random
import time
from pathlib import Path

MISSING_CSV        = "missing_observation_sequences.csv"
OUT_ALERTS_CSV     = "missing_elementary_alerts1.csv"
OUT_GT_CSV         = "missing_ground_truth1.csv"
SEED               = 42
ID_START           = 1
SCENARIO_PREFIX    = "MISSING"

SIM_START        = datetime.datetime(2025, 8, 1)
SIM_END          = datetime.datetime(2026, 3, 31, 23, 59, 59)
CORRELATION_WIN  = datetime.timedelta(days=7)

ALERT_TYPE_STAGE = {
    "disguised_exe_alert":             0,
    "file_hash_alert":                 0,
    "email_attachment_alert":          0,
    "backdoor_alert":                  1,
    "powershell_exe_alert":            1,
    "log_tamper_alert":                2,
    "lolbins_alert":                   2,
    "process_injection_alert":         2,
    "brute_force_alert":               3,
    "credential_dump_alert":           3,
    "pass_hash_alert":                 4,
    "wmi_alert":                       4,
    "compressed_encrypted_data_alert": 5,
    "data_stage_alert":                5,
    "dns_tunnel_alert":                6,
    "tor_alert":                       6,
    "binary_modify_alert":             7,
    "nc_alert":                        8,
    "persistence_loop_alert":          9,
}

STAGE_NAMES = {
    0: "Initial Access",
    1: "Establish Foothold",
    2: "Covering Tracks",
    3: "Privilege Escalation",
    4: "Lateral Movement",
    5: "Data Collection & Preparation",
    6: "Data Exfiltration",
    7: "Persistence Loop",
    8: "Non Complete",
    9: "Persistence",
}

TECHNIQUE_ID_MAP = {
    "disguised_exe_alert":             "T1566.002",
    "file_hash_alert":                 "T1189",
    "email_attachment_alert":          "T1566.001",
    "backdoor_alert":                  "T1547.001",
    "powershell_exe_alert":            "T1059.001",
    "log_tamper_alert":                "T1070",
    "lolbins_alert":                   "T1218",
    "process_injection_alert":         "T1055",
    "brute_force_alert":               "T1110",
    "credential_dump_alert":           "T1003",
    "pass_hash_alert":                 "T1550.002",
    "wmi_alert":                       "T1047",
    "compressed_encrypted_data_alert": "T1560.001",
    "data_stage_alert":                "T1074.001",
    "dns_tunnel_alert":                "T1071.004",
    "tor_alert":                       "T1090.003",
    "binary_modify_alert":             "T1565.001",
    "nc_alert":                        "T1059.004",
    "persistence_loop_alert":          "T1547",
}

PROTOCOL_MAP = {
    "disguised_exe_alert":             "HTTP",
    "file_hash_alert":                 "HTTP",
    "email_attachment_alert":          "SMTP",
    "backdoor_alert":                  "TCP",
    "powershell_exe_alert":            "HTTPS",
    "log_tamper_alert":                "SMB",
    "lolbins_alert":                   "HTTP",
    "process_injection_alert":         "",
    "brute_force_alert":               "RDP",
    "credential_dump_alert":           "SMB",
    "pass_hash_alert":                 "SMB",
    "wmi_alert":                       "WMI",
    "compressed_encrypted_data_alert": "",
    "data_stage_alert":                "SMB",
    "dns_tunnel_alert":                "DNS",
    "tor_alert":                       "HTTPS",
    "binary_modify_alert":             "",
    "nc_alert":                        "TCP",
    "persistence_loop_alert":          "",
}

EXTERNAL_DST = {"disguised_exe_alert", "file_hash_alert", "email_attachment_alert", "dns_tunnel_alert"}
TOR_SERVERS  = [f"198.51.100.{i}" for i in range(1, 10)]

def _random_public_ip():
    while True:
        ip = ipaddress.IPv4Address(random.randint(1, (1 << 32) - 1))
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local:
            continue
        s = str(ip)
        if not s.startswith("149.170.") and not s.startswith("198.51.100."):
            return s

def random_campus_ip():
    base = int(ipaddress.IPv4Address("149.170.0.0"))
    return str(ipaddress.IPv4Address(base + random.randint(1, 254 * 256 - 2)))

def _dst_ip(alert_type):
    if alert_type in EXTERNAL_DST: return _random_public_ip()
    if alert_type == "tor_alert":  return random.choice(TOR_SERVERS)
    return random_campus_ip()

def _dst_port(alert_type):
    m = {
        "disguised_exe_alert": 80,
        "file_hash_alert":     80,
        "dns_tunnel_alert":    53,
        "pass_hash_alert":     445,
        "wmi_alert":           135,
        "nc_alert":            4444,
    }
    if alert_type in m:                          return m[alert_type]
    if alert_type == "email_attachment_alert":   return random.choice([143, 993, 443])
    if alert_type == "backdoor_alert":           return random.randint(1025, 65531)
    if alert_type in ("powershell_exe_alert", "tor_alert"): return random.choice([443, 80])
    if alert_type == "brute_force_alert":        return random.choice([21, 22])
    return None

def random_scenario_start():
    max_start = SIM_END - CORRELATION_WIN
    delta = int((max_start - SIM_START).total_seconds())
    return SIM_START + datetime.timedelta(seconds=random.randint(0, delta))

def spread_timestamps(scenario_start, n):
    total_secs = int(CORRELATION_WIN.total_seconds())  # 604800
    offsets = sorted(random.sample(range(total_secs), n))
    base = int(scenario_start.timestamp())
    return [base + o for o in offsets]

def build_alert_row(alert_id, alert_type, timestamp, src_ip, scenario_id, stage_index):
    stage = ALERT_TYPE_STAGE.get(alert_type, -1)
    return {
        "alert_id":              alert_id,
        "alert_type":            alert_type,
        "timestamp":             timestamp,
        "src_ip":                src_ip,
        "src_port":              random.randint(49152, 65535),
        "dst_ip":                _dst_ip(alert_type),
        "dst_port":              _dst_port(alert_type),
        "technique_id":          TECHNIQUE_ID_MAP.get(alert_type, ""),
        "technique_name":        STAGE_NAMES.get(stage, "Unknown"),
        "protocol":              PROTOCOL_MAP.get(alert_type, ""),
        "infected_host":         src_ip,
        "stage":                 stage,
        "scenario_id":           scenario_id,
        "scenario_stage_index":  stage_index,
        "is_apt":                1,
    }

STEP_COLS = [f"step_{i}" for i in range(1, 9)]

def load_missing(filepath):
    entries = []
    with open(filepath, newline="") as f:
        for row in csv.DictReader(f):
            obs = [row.get(c, "").strip() for c in STEP_COLS if row.get(c, "").strip()]
            count = int(row.get("count", 1))
            stage_sequence = row.get("stage_sequence", "")
            if obs and count > 0:
                entries.append({
                    "obs_seq":        obs,
                    "stage_sequence": stage_sequence,
                    "count":          count,
                })
    total = sum(e["count"] for e in entries)
    print(f"[INFO] {len(entries)} unique sequences → {total} scenarios → {total * 8} alerts")
    return entries

GT_FIELDS = [
    "scenario_id", "stage_sequence", "observation_sequence",
    "num_stages", "stages_included", "stage_names",
    "infected_host", "scenario_start", "scenario_end", "n_alerts", "alert_ids",
]

ALERT_FIELDS = [
    "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
    "dst_ip", "dst_port", "technique_id", "technique_name", "protocol",
    "infected_host", "stage", "scenario_id", "scenario_stage_index", "is_apt",
]

def unique_campus_ips(n):
    base = int(ipaddress.IPv4Address("149.0.0.0"))
    return [
        str(ipaddress.IPv4Address(base + random.randint(1, 2999)))
        for _ in range(n)
    ]

# def unique_campus_ips(n):
#     base = int(ipaddress.IPv4Address("149.0.0.0"))
#     all_ips = [str(ipaddress.IPv4Address(base + i)) for i in range(1, 254 * 256 - 1)]
#     return random.sample(all_ips, n)

def generate(entries, out_alerts, out_gt, id_start):
    all_alerts  = []
    gt_records  = []
    scenario_counter = 0
    total_scenarios = sum(e["count"] for e in entries)
    ip_pool = unique_campus_ips(total_scenarios)

    for entry in entries:
        obs_seq        = entry["obs_seq"]
        stage_sequence = entry["stage_sequence"]
        n              = len(obs_seq)

        for _ in range(entry["count"]):
            scenario_counter += 1
            sid          = f"{SCENARIO_PREFIX}-{scenario_counter:05d}"
            infected_host = ip_pool[scenario_counter - 1]
            scen_start   = random_scenario_start()
            timestamps   = spread_timestamps(scen_start, n)

            alert_ids_for_gt = []
            for idx, (alert_type, ts) in enumerate(zip(obs_seq, timestamps)):
                aid = id_start + len(all_alerts)
                row = build_alert_row(aid, alert_type, ts, infected_host, sid, idx)
                all_alerts.append(row)
                alert_ids_for_gt.append(aid)

            stages_included = [ALERT_TYPE_STAGE.get(a, -1) for a in obs_seq]
            gt_records.append({
                "scenario_id":          sid,
                "stage_sequence":       stage_sequence,
                "observation_sequence": ";".join(obs_seq),
                "num_stages":           n,
                "stages_included":      ";".join(str(s) for s in stages_included),
                "stage_names":          ";".join(STAGE_NAMES.get(s, "?") for s in stages_included),
                "infected_host":        infected_host,
                "scenario_start":       int(scen_start.timestamp()),
                "scenario_end":         timestamps[-1],
                "n_alerts":             n,
                "alert_ids":            ";".join(str(i) for i in alert_ids_for_gt),
            })

    all_alerts.sort(key=lambda a: a["timestamp"])

    with open(out_alerts, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(all_alerts)

    with open(out_gt, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=GT_FIELDS)
        writer.writeheader()
        writer.writerows(gt_records)

    print(f"\n── Generation summary ───────────────────────────────────────────")
    print(f"  Scenarios generated  : {scenario_counter}")
    print(f"  Elementary alerts    : {len(all_alerts)}")
    print(f"  Alerts CSV  → {out_alerts}")
    print(f"  Ground truth → {out_gt}")

    from collections import defaultdict
    scen_times = defaultdict(list)
    for a in all_alerts:
        scen_times[a["scenario_id"]].append(a["timestamp"])
    violations = 0
    for sid, times in scen_times.items():
        times.sort()
        if (times[-1] - times[0]) > CORRELATION_WIN.total_seconds():
            violations += 1
    print(f"  Window violations    : {violations} (should be 0)")


if __name__ == "__main__":
    if SEED is not None:
        random.seed(SEED)
        print(f"[INFO] Seed: {SEED}")

    t0 = time.time()
    entries = load_missing(MISSING_CSV)
    generate(entries, OUT_ALERTS_CSV, OUT_GT_CSV, id_start=ID_START)
    print(f"[INFO] Done in {time.time() - t0:.2f}s")