import random
import datetime
import ipaddress
import csv
import time
from config.constants import FilePaths

STAGE_NAMES = {
    0: "Initial Access",
    1: "Establish Foothold",
    2: "Defense Evasion",
    3: "Privilege Escalation",
    4: "Lateral Movement",
    5: "Data Collection & Preparation",
    6: "Data Exfiltration",
}

alert_type_stage = {
    "disguised_exe_alert": 0,
    "file_hash_alert": 0,
    "email_attachment_alert": 0,
    "backdoor_alert": 1,
    "powershell_exe_alert": 1,
    "log_tamper_alert": 2,
    "lolbins_alert": 2,
    "process_injection_alert": 2,
    "brute_force_alert": 3,
    "credential_dump_alert": 3,
    "pass_hash_alert": 4,
    "wmi_alert": 4,
    "compressed_encrypted_data_alert": 5,
    "data_stage_alert": 5,
    "dns_tunnel_alert": 6,
    "tor_alert": 6,
}

alert_types = list(alert_type_stage.keys())

stage_alert_types = {}
for _at, _stg in alert_type_stage.items():
    stage_alert_types.setdefault(_stg, []).append(_at)

technique_id_map = {
    "disguised_exe_alert": "T1566.002",
    "file_hash_alert": "T1189",
    "email_attachment_alert": "T1566.001",
    "backdoor_alert": "T1547.001",
    "powershell_exe_alert": "T1059.001",
    "log_tamper_alert": "T1070",
    "lolbins_alert": "T1218",
    "process_injection_alert": "T1055",
    "brute_force_alert": "T1110",
    "credential_dump_alert": "T1003",
    "pass_hash_alert": "T1550.002",
    "wmi_alert": "T1047",
    "data_stage_alert": "T1074.001",
    "compressed_encrypted_data_alert": "T1560.001",
    "dns_tunnel_alert": "T1071.004",
    "tor_alert": "T1090.003",
}

protocol_map = {
    "disguised_exe_alert": "HTTP",
    "file_hash_alert": "HTTP",
    "email_attachment_alert": "SMTP",
    "backdoor_alert": "TCP",
    "powershell_exe_alert": "HTTPS",
    "log_tamper_alert": "SMB",
    "lolbins_alert": "HTTP",
    "process_injection_alert": "",
    "brute_force_alert": "RDP",
    "credential_dump_alert": "SMB",
    "pass_hash_alert": "SMB",
    "wmi_alert": "WMI",
    "compressed_encrypted_data_alert": "",
    "data_stage_alert": "SMB",
    "dns_tunnel_alert": "DNS",
    "tor_alert": "HTTPS",
}

tor_server_list = [f"198.51.100.{i}" for i in range(1, 10)]
current_folder_name = "data_generation_no_feedback"

CORRELATION_TIME = datetime.timedelta(days=7)

SIM_START = datetime.datetime(2025, 8, 1)
SIM_END = datetime.datetime(2026, 3, 31, 23, 59, 59)

N_FULL_SCENARIOS = 200
N_SUB_SCENARIOS = {
    6: 100,
    5: 100,
    4: 100,
    3: 100,
    2: 100,
}
N_RANDOM_ALERTS = 3600

def random_public_ip(exclude_prefixes=[]):
    while True:
        ip_int = random.randint(1, (1 << 32) - 1)
        ip = ipaddress.IPv4Address(ip_int)
        ip_str = str(ip)
        if not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local):
            if not any(ip_str.startswith(prefix) for prefix in exclude_prefixes):
                return ip_str


def random_ip(campus=True):
    if campus:
        # Default Unit Network: 149.170.0.0/16
        base = int(ipaddress.IPv4Address("149.170.0.0"))
        offset = random.randint(1, (254 * 256) - 2)
        return str(ipaddress.IPv4Address(base + offset))
    else:
        return random_public_ip(["149.170.", "198.51.100."])


def random_timestamp(start=SIM_START, end=SIM_END):
    return start + datetime.timedelta(
        seconds=random.randint(0, int((end - start).total_seconds()))
    )


def calculate_dst_ip(alert_type):
    if alert_type in ["disguised_exe_alert", "file_hash_alert", "email_attachment_alert", "dns_tunnel_alert"]:
        return random_ip(campus=False)
    elif alert_type in [
        'backdoor_alert', 'powershell_exe_alert',
        'log_tamper_alert', 'lolbins_alert', 'process_injection_alert',
        'brute_force_alert', 'credential_dump_alert',
        'pass_hash_alert', 'wmi_alert',
        'compressed_encrypted_data_alert', 'data_stage_alert',
    ]:
        return random_ip(campus=True)
    elif alert_type == "tor_alert":
        return random.choice(tor_server_list)
    return None


def calculate_dst_port(alert_type):
    if alert_type in ['disguised_exe_alert', 'file_hash_alert']:
        return 80
    elif alert_type in ['dns_tunnel_alert']:
        return 53
    elif alert_type in ['email_attachment_alert']:
        return random.choice([143, 993, 443])
    elif alert_type in ['backdoor_alert']:
        return random.randint(1025, 65531)
    elif alert_type in ['powershell_exe_alert', 'tor_alert']:
        return random.choice([443, 80])
    elif alert_type in ['brute_force_alert']:
        return random.choice([21, 22])
    elif alert_type in ['pass_hash_alert']:
        return 445
    elif alert_type in ['wmi_alert']:
        return 135
    return None

def get_technique_ID(alert_type):
    return technique_id_map[alert_type]

def get_technique_name(alert_type):
    return STAGE_NAMES[alert_type_stage[alert_type]]

def get_protocol(alert_type):
    return protocol_map[alert_type]

def build_alert_row(alert_type, timestamp, src_ip, dst_ip=None, dst_port=None,
                     scenario_id="", scenario_stage_index=""):
    src_port = random.randint(49152, 65535)
    if dst_ip is None:
        dst_ip = calculate_dst_ip(alert_type)
    if dst_port is None:
        dst_port = calculate_dst_port(alert_type)

    return {
        "alert_type": alert_type,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "technique_id": get_technique_ID(alert_type),
        "technique_name": get_technique_name(alert_type),
        "protocol": get_protocol(alert_type),
        "infected_host": src_ip,
        "stage": alert_type_stage[alert_type],
        "scenario_id": scenario_id,
        "scenario_stage_index": scenario_stage_index,
        "is_apt": 1 if scenario_id else 0,
    }

def generate_random_alert():
    alert_type = random.choice(alert_types)
    timestamp = random_timestamp()
    src_ip = random_ip(campus=True)
    return build_alert_row(alert_type, timestamp, src_ip)

def generate_random_dataset(n):
    return [generate_random_alert() for _ in range(n)]


def choose_sub_scenario_stages(n_stages):
    stages = sorted(random.sample(range(0, 7), n_stages))
    return stages

def generate_planted_scenario(scenario_id, stages_included, scenario_type):
    infected_host = random_ip(campus=True)
    latest_start = SIM_END - CORRELATION_TIME
    scenario_start = random_timestamp(start=SIM_START, end=latest_start)

    n = len(stages_included)
    max_offset = int(CORRELATION_TIME.total_seconds())
    offsets = sorted(random.sample(range(0, max_offset), n))

    alert_rows = []
    alert_ids_placeholder = []
    for idx, (stage, offset) in enumerate(zip(stages_included, offsets)):
        alert_type = random.choice(stage_alert_types[stage])
        ts = scenario_start + datetime.timedelta(seconds=offset)
        row = build_alert_row(
            alert_type, ts, infected_host,
            scenario_id=scenario_id,
            scenario_stage_index=idx,
        )
        alert_rows.append(row)

    ground_truth_record = {
        "scenario_id": scenario_id,
        "scenario_type": scenario_type,       # "full" or "sub"
        "num_stages": n,
        "stages_included": ";".join(str(s) for s in stages_included),
        "stage_names": ";".join(STAGE_NAMES[s] for s in stages_included),
        "infected_host": infected_host,
        "scenario_start": scenario_start.strftime("%Y-%m-%d %H:%M:%S"),
        "scenario_end": (scenario_start + datetime.timedelta(seconds=offsets[-1])).strftime("%Y-%m-%d %H:%M:%S"),
        "n_alerts": n,
        "alert_ids": "",
    }
    return alert_rows, ground_truth_record


def generate_planted_dataset():
    all_rows = []
    gt_records = []
    scenario_counter = 0

    for _ in range(N_FULL_SCENARIOS):
        scenario_counter += 1
        scenario_id = f"APT-{scenario_counter:05d}"
        stages = list(range(0, 7))
        rows, gt = generate_planted_scenario(scenario_id, stages, "full")
        all_rows.extend(rows)
        gt_records.append(gt)

    for k, count in N_SUB_SCENARIOS.items():
        for _ in range(count):
            scenario_counter += 1
            scenario_id = f"APT-{scenario_counter:05d}"
            stages = choose_sub_scenario_stages(k)
            rows, gt = generate_planted_scenario(scenario_id, stages, "sub")
            all_rows.extend(rows)
            gt_records.append(gt)

    return all_rows, gt_records

FIELDNAMES = [
    "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
    "dst_ip", "dst_port", "technique_id", "technique_name", "protocol",
    "infected_host", "stage",
    "scenario_id", "scenario_stage_index", "is_apt",
]


def write_alerts_to_csv(alerts, filename):
    alerts_sorted = sorted(alerts, key=lambda a: a["timestamp"])
    scenario_to_alert_ids = {}

    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        for i, alert in enumerate(alerts_sorted, start=1):
            alert_row = {"alert_id": i, **alert}
            writer.writerow(alert_row)
            sid = alert.get("scenario_id", "")
            if sid:
                scenario_to_alert_ids.setdefault(sid, []).append(i)

    return scenario_to_alert_ids


def write_ground_truth_csv(gt_records, scenario_to_alert_ids, filename):
    fieldnames = [
        "scenario_id", "scenario_type", "num_stages", "stages_included",
        "stage_names", "infected_host", "scenario_start", "scenario_end",
        "n_alerts", "alert_ids",
    ]
    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for gt in gt_records:
            sid = gt["scenario_id"]
            alert_ids = scenario_to_alert_ids.get(sid, [])
            gt["alert_ids"] = ";".join(str(a) for a in alert_ids)
            writer.writerow(gt)

if __name__ == "__main__":
    start_all = time.time()
    print("Data Generation Start at:", datetime.datetime.now())

    random_alerts = generate_random_dataset(N_RANDOM_ALERTS)
    planted_alerts, gt_records = generate_planted_dataset()

    all_alerts = random_alerts + planted_alerts
    total_planted = len(planted_alerts)
    total_random = len(random_alerts)
    size = total_planted + total_random

    print(f"Planted APT alerts: {total_planted} "
          f"({len(gt_records)} scenarios: "
          f"{N_FULL_SCENARIOS} full + {sum(N_SUB_SCENARIOS.values())} sub)")
    print(f"Random (uncorrelated) alerts: {total_random}")
    print(f"Total alerts: {size}")

    alerts_path = FilePaths.FOLDER_PATH / current_folder_name / f"new/data/dataset_generated_{size}.csv"
    gt_path = FilePaths.FOLDER_PATH / current_folder_name / f"new/data/ground_truth_{size}.csv"

    for path in (alerts_path, gt_path):
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            print(f"File created: {path}")

    scenario_to_alert_ids = write_alerts_to_csv(all_alerts, alerts_path)
    write_ground_truth_csv(gt_records, scenario_to_alert_ids, gt_path)

    end_all = time.time()
    print("Data Generation Done at:", datetime.datetime.now())
    print(f"Alerts written to: {alerts_path}")
    print(f"Ground truth written to: {gt_path}")
    print(f"Total runtime: {end_all - start_all:.3f} seconds")