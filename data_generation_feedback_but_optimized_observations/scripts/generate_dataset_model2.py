import csv
import datetime
import ipaddress
import random
import time
from pathlib import Path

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
    "persistence_alert":               "T1547",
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
    "persistence_alert":               "",
    "persistence_loop_alert":          "",
}

EXTERNAL_DST = {"disguised_exe_alert", "file_hash_alert", "email_attachment_alert", "dns_tunnel_alert"}
TOR_SERVERS  = [f"198.51.100.{i}" for i in range(1, 10)]
ALL_ALERT_TYPES = list(ALERT_TYPE_STAGE.keys())

SIM_START = datetime.datetime(2025, 8, 1)
SIM_END = datetime.datetime(2026, 3, 31, 23, 59, 59)
CORRELATION_WIN = datetime.timedelta(days=7)

def _random_public_ip(exclude=()):
    while True:
        ip = ipaddress.IPv4Address(random.randint(1, (1 << 32) - 1))
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local:
            continue
        s = str(ip)
        if not any(s.startswith(p) for p in exclude):
            return s

def random_ip(campus=True):
    if campus:
        base = int(ipaddress.IPv4Address("149.170.0.0"))
        return str(ipaddress.IPv4Address(base + random.randint(1, 254 * 256 - 2)))
    return _random_public_ip(["149.170.", "198.51.100."])

def random_timestamp(start=SIM_START, end=SIM_END):
    return start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))

def _dst_ip(alert_type):
    if alert_type in EXTERNAL_DST: return random_ip(campus=False)
    if alert_type == "tor_alert":  return random.choice(TOR_SERVERS)
    return random_ip(campus=True)

def _dst_port(alert_type):
    m = {"disguised_exe_alert": 80, "file_hash_alert": 80, "dns_tunnel_alert": 53,
         "pass_hash_alert": 445, "wmi_alert": 135, "nc_alert": 4444}
    if alert_type in m: return m[alert_type]
    if alert_type == "email_attachment_alert": return random.choice([143, 993, 443])
    if alert_type == "backdoor_alert":         return random.randint(1025, 65531)
    if alert_type in ("powershell_exe_alert", "tor_alert"): return random.choice([443, 80])
    if alert_type == "brute_force_alert":      return random.choice([21, 22])
    return None

def build_alert_row(alert_type, timestamp, src_ip, scenario_id="", scenario_stage_index=""):
    stage = ALERT_TYPE_STAGE.get(alert_type, -1)
    return {
        "alert_type":           alert_type,
        "timestamp":            timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip":               src_ip,
        "src_port":             random.randint(49152, 65535),
        "dst_ip":               _dst_ip(alert_type),
        "dst_port":             _dst_port(alert_type),
        "technique_id":         TECHNIQUE_ID_MAP.get(alert_type, ""),
        "technique_name":       STAGE_NAMES.get(stage, "Unknown"),
        "protocol":             PROTOCOL_MAP.get(alert_type, ""),
        "infected_host":        src_ip,
        "stage":                stage,
        "scenario_id":          scenario_id,
        "scenario_stage_index": scenario_stage_index,
        "is_apt":               1 if scenario_id else 0,
    }

def generate_random_alerts(n):
    return [build_alert_row(random.choice(ALL_ALERT_TYPES), random_timestamp(), random_ip())
            for _ in range(n)]

def generate_planted_scenario(scenario_id, obs_sequence, stage_sequence):
    infected_host  = random_ip(campus=True)
    scenario_start = random_timestamp(start=SIM_START, end=SIM_END - CORRELATION_WIN)
    n              = len(obs_sequence)
    offsets        = sorted(random.sample(range(int(CORRELATION_WIN.total_seconds())), n))

    alert_rows = []
    for idx, (alert_type, offset) in enumerate(zip(obs_sequence, offsets)):
        ts  = scenario_start + datetime.timedelta(seconds=offset)
        alert_rows.append(build_alert_row(alert_type, ts, infected_host,
                                          scenario_id=scenario_id,
                                          scenario_stage_index=idx))

    stages_included = [ALERT_TYPE_STAGE.get(a, -1) for a in obs_sequence]
    gt = {
        "scenario_id":         scenario_id,
        "stage_sequence":      stage_sequence,
        "observation_sequence": ";".join(obs_sequence),
        "num_stages":          n,
        "stages_included":     ";".join(str(s) for s in stages_included),
        "stage_names":         ";".join(STAGE_NAMES.get(s, "?") for s in stages_included),
        "infected_host":       infected_host,
        "scenario_start":      scenario_start.strftime("%Y-%m-%d %H:%M:%S"),
        "scenario_end":        (scenario_start + datetime.timedelta(seconds=offsets[-1])).strftime("%Y-%m-%d %H:%M:%S"),
        "n_alerts":            n,
        "alert_ids":           "",
    }
    return alert_rows, gt

MAX_STEPS = 8
STEP_COLS = [f"step_{i}" for i in range(1, MAX_STEPS + 1)]

def _row_to_obs(row):
    return tuple(row[c] for c in STEP_COLS if row.get(c, "").strip())

def load_missing_csv(filepath):
    entries = []
    with open(filepath, newline="") as f:
        for row in csv.DictReader(f):
            obs = _row_to_obs(row)
            cnt = int(row.get("count", 1))
            if obs and cnt > 0:
                entries.append({"obs_seq": obs, "stage_sequence": row.get("stage_sequence", ""), "count": cnt})
    print(f"[INFO] {len(entries)} entries from '{filepath}' → {sum(e['count'] for e in entries)} scenarios")
    return entries

def load_existing_obs_csv(filepath, default_count=1):
    entries = []
    with open(filepath, newline="") as f:
        reader = csv.DictReader(f)
        has_count = "count" in (reader.fieldnames or [])
        for row in reader:
            obs = _row_to_obs(row)
            cnt = int(row["count"]) if has_count and row.get("count") else default_count
            if obs and cnt > 0:
                entries.append({"obs_seq": obs, "stage_sequence": row.get("stage_sequence", ""), "count": cnt})
    print(f"[INFO] {len(entries)} entries from '{filepath}' → {sum(e['count'] for e in entries)} scenarios")
    return entries

ALERT_FIELDS = [
    "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
    "dst_ip", "dst_port", "technique_id", "technique_name", "protocol",
    "infected_host", "stage", "scenario_id", "scenario_stage_index", "is_apt",
]
GT_FIELDS = [
    "scenario_id", "stage_sequence", "observation_sequence",
    "num_stages", "stages_included", "stage_names",
    "infected_host", "scenario_start", "scenario_end", "n_alerts", "alert_ids",
]

def write_alerts_csv(alerts, filepath):
    alerts_sorted = sorted(alerts, key=lambda a: a["timestamp"])
    sid_to_ids = {}
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        for i, alert in enumerate(alerts_sorted, 1):
            writer.writerow({"alert_id": i, **alert})
            sid = alert.get("scenario_id", "")
            if sid:
                sid_to_ids.setdefault(sid, []).append(i)
    return sid_to_ids

def write_gt_csv(gt_records, sid_to_ids, filepath):
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=GT_FIELDS)
        writer.writeheader()
        for gt in gt_records:
            gt["alert_ids"] = ";".join(str(a) for a in sid_to_ids.get(gt["scenario_id"], []))
            writer.writerow(gt)

def generate_dataset(entries, n_random, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)

    seen = {}
    for e in entries:
        key = e["obs_seq"]
        if key in seen:
            seen[key]["count"] += e["count"]
        else:
            seen[key] = dict(e)

    all_apt_alerts, gt_records = [], []
    for counter, entry in enumerate(seen.values(), 1):
        for _ in range(entry["count"]):
            sid = f"APT-{counter:05d}"
            rows, gt = generate_planted_scenario(sid, entry["obs_seq"], entry["stage_sequence"])
            all_apt_alerts.extend(rows)
            gt_records.append(gt)
            counter += 1

    gt_records2, all_apt_alerts2 = [], []
    counter = 0
    seen2 = {}
    for e in seen.values():
        for _ in range(e["count"]):
            counter += 1
            sid = f"APT-{counter:05d}"
            rows, gt = generate_planted_scenario(sid, e["obs_seq"], e["stage_sequence"])
            all_apt_alerts2.extend(rows)
            gt_records2.append(gt)

    random_alerts = generate_random_alerts(n_random)
    all_alerts    = random_alerts + all_apt_alerts2

    alerts_path = output_dir / "dataset_generated.csv"
    gt_path     = output_dir / "ground_truth.csv"
    sid_to_ids  = write_alerts_csv(all_alerts, alerts_path)
    write_gt_csv(gt_records2, sid_to_ids, gt_path)

    from collections import Counter
    lc = Counter(gt["n_alerts"] for gt in gt_records2)
    print(f"\n── Generation summary ───────────────────────────────────────────────")
    print(f"  Unique obs sequences : {len(seen)}")
    print(f"  Planted scenarios    : {counter}")
    print(f"  Planted alerts       : {len(all_apt_alerts2)}")
    print(f"  Random noise alerts  : {len(random_alerts)}")
    print(f"  Total alerts         : {len(all_alerts)}")
    print(f"  Alerts CSV  → {alerts_path}")
    print(f"  Ground truth → {gt_path}")
    print(f"\n── APT lifecycle length breakdown ───────────────────────────────────")
    for length in sorted(lc):
        print(f"  {length}-alert life cycle : {lc[length]}")

def main():
    MISSING_CSV = "missing_observation_sequences.csv"
    EXISTING_OBS_CSV = "unique_rows_by_observations.csv"
    EXISTING_COUNT = 3
    N_RANDOM = 53695
    OUTPUT_DIR = ""
    SEED = None

    if SEED is not None:
        random.seed(SEED)
        print(f"[INFO] Random seed: {SEED}")

    entries = []
    if MISSING_CSV:
        entries.extend(load_missing_csv(MISSING_CSV))
    if EXISTING_OBS_CSV:
        entries.extend(load_existing_obs_csv(EXISTING_OBS_CSV, EXISTING_COUNT))

    if not entries:
        print("[ERROR] No input files configured. Set MISSING_CSV or EXISTING_OBS_CSV above.")
        return

    t0 = time.time()
    print(f"\n[INFO] Started at {datetime.datetime.now()}")
    generate_dataset(entries, N_RANDOM, Path(OUTPUT_DIR))
    print(f"[INFO] Done in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
