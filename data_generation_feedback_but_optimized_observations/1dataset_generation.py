import random
import ipaddress
import csv
import time
import datetime
from config.constants import FilePaths

alert_types = [
    "disguised_exe_alert", "file_hash_alert", "email_attachment_alert",    # STAGE 0: INITIAL ACCESS
    "backdoor_alert", "powershell_exe_alert",                              # STAGE 1: ESTABLISH FOOTHOLD
    "log_tamper_alert", "lolbins_alert", "process_injection_alert",        # STAGE 2: COVERING TRACKS
    "brute_force_alert", "credential_dump_alert",                          # STAGE 3: PRIVILEGE ESCALATION
    "pass_hash_alert", "wmi_alert",                                        # STAGE 4: LATERAL MOVEMENT
    "compressed_encrypted_data_alert", "data_stage_alert",                 # STAGE 5: DATA COLLECTION AND PREPARATION
    "dns_tunnel_alert", "tor_alert",                                        # STAGE 6: DATA EXFILTRATION
    "binary_modify_alert"                                                  # STAGE 7: PERSISTENCE
]

technique_id_map = {
    "disguised_exe_alert": "T1566.002",
    "file_hash_alert": "T1189",
    "email_attachment_alert": "T1566.001",
    "backdoor_alert": "T1547.001",
    "powershell_exe_alert": "T1059.001",
    "log_tamper_alert": "T1685",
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
    "binary_modify_alert": "T1554"
}

technique_name_map = {
    "disguised_exe_alert": "Initial Access",
    "file_hash_alert": "Initial Access",
    "email_attachment_alert": "Intial Access",
    "backdoor_alert": "Persistence",
    "powershell_exe_alert": "Execution",
    "log_tamper_alert": "Defense or Modify",
    "lolbins_alert": "Stealth",
    "process_injection_alert": "Privilege Escalation",
    "brute_force_alert": "Credential Access",
    "credential_dump_alert": "Credential Access",
    "pass_hash_alert": "Lateral Movement",
    "wmi_alert": "Execution",
    "compressed_encrypted_data_alert": "Collection",
    "data_stage_alert": "Collection",
    "dns_tunnel_alert": "Command and Control",
    "tor_alert": "Command and Control",
    "binary_modify_alert": "Persistence"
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
    "binary_modify_alert": ""
}

tor_server_list = [f"198.51.100.{i}" for i in range(1, 10)]
current_folder_name = "data_generation_feedback_but_optimized_observations"

def _ip_to_int(ip_str):
    return int(ipaddress.IPv4Address(ip_str))

_PUBLIC_RANGES = [
    (_ip_to_int("8.0.0.0"), _ip_to_int("8.255.255.255")),
    (_ip_to_int("203.0.113.0"), _ip_to_int("203.0.113.255")),
    (_ip_to_int("93.184.0.0"), _ip_to_int("93.184.255.255")),
]

_CAMPUS_BASE = _ip_to_int("149.170.0.0")


def _int_to_ip(ip_int):
    return f"{(ip_int >> 24) & 255}.{(ip_int >> 16) & 255}.{(ip_int >> 8) & 255}.{ip_int & 255}"

def random_public_ip():
    start, end = random.choice(_PUBLIC_RANGES)
    return _int_to_ip(random.randint(start, end))

def random_ip(campus=True):
    if campus:
        # Default Unit Network: 149.170.0.0/16
        offset = random.randint(1, (254 * 256) - 2)
        return _int_to_ip(_CAMPUS_BASE + offset)
    else:
        return random_public_ip()

def random_timestamp():
    start = datetime.datetime(2025, 8, 1)
    end = datetime.datetime(2026, 3, 31, 23, 59, 59)
    return int((start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).timestamp())

def calculate_dst_ip(alert_type):
    if alert_type in ["disguised_exe_alert", "file_hash_alert", "email_attachment_alert", "dns_tunnel_alert"]:
        return random_ip(campus=False)
    elif alert_type in ['backdoor_alert', 'powershell_exe_alert',
                        'log_tamper_alert', 'lolbins_alert', 'process_injection_alert',
                        'brute_force_alert', 'credential_dump_alert',
                        'pass_hash_alert', 'wmi_alert',
                        'compressed_encrypted_data_alert', 'data_stage_alert',
                        'binary_modify_alert']:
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
    else:
        return None

def getStage(alert_type):
    if alert_type in ["disguised_exe_alert", "file_hash_alert", "email_attachment_alert"]:
        return 0
    elif alert_type in ["backdoor_alert", "powershell_exe_alert"]:
        return 1
    elif alert_type in ["log_tamper_alert", "lolbins_alert", "process_injection_alert"]:
        return 2
    elif alert_type in ["brute_force_alert", "credential_dump_alert"]:
        return 3
    elif alert_type in ["pass_hash_alert", "wmi_alert"]:
        return 4
    elif alert_type in ["compressed_encrypted_data_alert", "data_stage_alert"]:
        return 5
    elif alert_type in ["dns_tunnel_alert", "tor_alert"]:
        return 6
    elif alert_type in ["binary_modify_alert"]:
        return 7

def get_technique_ID(alert_type):
    return technique_id_map[alert_type]

def get_technique_name(alert_type):
    return technique_name_map[alert_type]

def get_protocol(alert_type):
    return protocol_map[alert_type]

def generate_alert():
    alert_type = random.choice(alert_types)
    timestamp = random_timestamp()
    src_ip = random_ip(campus=True)
    src_port = random.randint(49152, 65535)

    dst_ip = calculate_dst_ip(alert_type)
    dst_port = calculate_dst_port(alert_type)

    technique_id = get_technique_ID(alert_type)
    technique_name = get_technique_name(alert_type)
    protocol = get_protocol(alert_type)
    stage = getStage(alert_type)
    infected_host = src_ip

    return {
        "alert_type": alert_type,
        "timestamp": timestamp,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "technique_id": technique_id,
        "technique_name": technique_name,
        "protocol": protocol,
        "infected_host": infected_host,
        "stage": stage
    }

def generate_dataset(n_random=10):
    return [generate_alert() for _ in range(n_random)]

FIELDNAMES = [
    "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
    "dst_ip", "dst_port", "technique_id", "technique_name", "protocol", "infected_host", "stage"
]

# def write_alerts_to_csv(alerts, filename):
#     with open(filename, mode='w', newline='') as f:
#         writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
#         writer.writeheader()
#         for i, alert in enumerate(alerts, start=1):
#             writer.writerow({"alert_id": i, **alert})

def generate_alerts_stream(n_total, batch_size=100_000):
    generated = 0
    while generated < n_total:
        current_batch = min(batch_size, n_total - generated)
        batch = [generate_alert() for _ in range(current_batch)]
        yield batch
        generated += current_batch

def write_alerts_to_csv_streaming(n_total, filename, batch_size=100_000):
    alert_id = 1
    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()

        for batch in generate_alerts_stream(n_total, batch_size):
            rows = []
            for alert in batch:
                rows.append({"alert_id": alert_id, **alert})
                alert_id += 1
            writer.writerows(rows)
            print(f"Written {alert_id - 1:,} / {n_total:,} alerts")

if __name__ == "__main__":
    print(FilePaths.FOLDER_PATH)
    start_all = time.time()
    print("Data Generation Start at:", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    size = FilePaths.FILE_SIZE

    file_path = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"

    if not file_path.exists():
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.touch()
        print(f"File created: {file_path}")

    write_alerts_to_csv_streaming(size, file_path, batch_size=10_000_000)

    end_all = time.time()
    print("Data Generation Done at:", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")