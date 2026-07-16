import random
import ipaddress
import csv
import time
from config.constants import FilePaths
import datetime

alert_types = [
    "disguised_exe_alert", "file_hash_alert", "email_attachment_alert",    # STAGE 0: INITIAL ACCESS
    "backdoor_alert", "powershell_exe_alert",                              # STAGE 1: ESTABLISH FOOTHOLD
    "log_tamper_alert", "lolbins_alert", "process_injection_alert",        # STAGE 2: COVERING TRACKS
    "brute_force_alert", "credential_dump_alert",                          # STAGE 3: PRIVILEGE ESCALATION
    "pass_hash_alert", "wmi_alert",                                        # STAGE 4: LATERAL MOVEMENT
    "compressed_encrypted_data_alert", "data_stage_alert",                 # STAGE 5: DATA COLLECTION AND PREPARATION
    "dns_tunnel_alert", "tor_alert",                                        # STAGE 6: DATA EXFILTRATION
    "binary_modify_alert"     # powershell_exe_alert, backdoor_alert (Duplicates)              # STAGE 7: PERSISTENCE
]

technique_id_map = {
    "disguised_exe_alert": "T1566.002", 
    "file_hash_alert": "T1189", 
    "email_attachment_alert": "T1566.001" ,     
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
    "email_attachment_alert": "Intial Access" ,     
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
    "email_attachment_alert": "SMTP" ,     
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

# outside default unit
# def random_public_ip(exclude_prefixes=[]):
#     while True:
#         ip_int = random.randint(1, (1 << 32) - 1)
#         ip = ipaddress.IPv4Address(ip_int)
#         ip_str = str(ip)
#         if not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local):
#             if not any(ip_str.startswith(prefix) for prefix in exclude_prefixes):
#                 return ip_str

def random_public_ip(exclude_prefixes=[]):
    allowed_ranges = [
        # ("1.0.0.0", "1.255.255.255"),
        ("8.0.0.0", "8.255.255.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("93.184.0.0", "93.184.255.255"),
    ]

    while True:
        start_str, end_str = random.choice(allowed_ranges)
        start = int(ipaddress.IPv4Address(start_str))
        end = int(ipaddress.IPv4Address(end_str))
        ip = ipaddress.IPv4Address(random.randint(start, end))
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

def random_timestamp():
    start = datetime.datetime(2025, 8, 1)
    end = datetime.datetime(2026, 3, 31, 23, 59, 59)
    # return (start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).strftime("%Y-%m-%d %H:%M:%S")

    # return (start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).isoformat()
    return int((start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).timestamp())

'''
Calculate the IP address based on the alert types.
3 options: i) Outside Science Department ii) Inside Science Department iii) TOR Server List
'''
def calculate_dst_ip(alert_type):
    dst_ip = None

    if alert_type in ["disguised_exe_alert", "file_hash_alert", "email_attachment_alert", "dns_tunnel_alert"]:
        dst_ip = random_ip(campus=False)

    elif alert_type in ['backdoor_alert', 'powershell_exe_alert',
                        'log_tamper_alert', 'lolbins_alert', 'process_injection_alert',
                        'brute_force_alert', 'credential_dump_alert',
                        'pass_hash_alert', 'wmi_alert',
                        'compressed_encrypted_data_alert', 'data_stage_alert',
                        'binary_modify_alert']:
        dst_ip = random_ip(campus=True)

    elif alert_type == "tor_alert":
        dst_ip = random.choice(tor_server_list)

    return dst_ip

'''
Calculating the port addresses for alert types.
'''
def calculate_dst_port(alert_type):
    dst_port = 0

    if alert_type in ['disguised_exe_alert', 'file_hash_alert']:
        dst_port = 80
    elif alert_type in ['dns_tunnel_alert']:
        dst_port = 53
    elif alert_type in ['email_attachment_alert']:
        dst_port = random.choice([143, 993, 443])
    elif alert_type in ['backdoor_alert']:
        dst_port = random.randint(1025, 65531)
    elif alert_type in ['powershell_exe_alert', 'tor_alert']:
        dst_port = random.choice([443, 80])
    elif alert_type in ['brute_force_alert']:
        dst_port = random.choice([21, 22])
    elif alert_type in ['pass_hash_alert']:
        dst_port = 445
    elif alert_type in ['wmi_alert']:
        dst_port = 135
    else:
        dst_port = None

    return dst_port

# Converts IpV4 address to Mac address. example, 192.168.0.1 -> 19:21:68:00:00:01
# def ip_to_mac(prefix: str, ip: str) -> str:
#     digit_string = "".join("{:03d}".format(int(o)) for o in ip.split("."))
#     # print(digit_string)
#     last_24_bytes =  ":".join(digit_string[i:i+2] for i in range(6, 12, 2))
#     return prefix + last_24_bytes

# This method return the equivalent Stage name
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
    # elif alert_type in ["nc_alert"]:
    #     return 8

# def get_os(ip):
#     os_exists = ip_os_map.get(ip, False)
#     if os_exists == False:
#         os_exists = random.choice(["windows", "linux", "mac"])
#         ip_os_map[ip] = os_exists
#     return os_exists

# get_technique_ID
def get_technique_ID(alert_type):
    return technique_id_map[alert_type]

# get_technique_name
def get_technique_name(alert_type):
    return technique_name_map[alert_type]

# get_protocol
def get_protocol(alert_type):
    return protocol_map[alert_type]

#Generate Alerts
def generate_alert():
    alert_type = random.choice(alert_types)
    timestamp = random_timestamp()
    src_ip = random_ip(campus=True)
    src_port = random.randint(49152, 65535)

    # src_os = get_os(src_ip)
    # print(type(src_ip), src_ip)
    # src_mac = ip_to_mac("AA:BB:CC:", src_ip)
    # print(src_mac)
    
    dst_ip = calculate_dst_ip(alert_type)
    dst_port = calculate_dst_port(alert_type)
    # dst_os = random.choice(["windows", "linux", "mac"])
    # dst_os = get_os(dst_ip)
    # dst_mac = ip_to_mac("XX:YY:ZZ:", dst_ip)

     # technique ID
    technique_id = get_technique_ID(alert_type)
    # technique name
    technique_name = get_technique_name(alert_type)
    # Protocol
    protocol = get_protocol(alert_type)

    stage = getStage(alert_type)
    infected_host = src_ip

    alert = {
        "alert_type": alert_type,
        "timestamp": timestamp,
        "src_ip": src_ip,
        "src_port": src_port,
        # "src_os": src_os,
        # "src_mac": src_mac,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        # "dst_os": dst_os,
        # "dst_mac": dst_mac,
        "technique_id": technique_id,
        "technique_name": technique_name,
        "protocol": protocol,
        "infected_host": infected_host,
        "stage": stage
    }

    return alert

# Generate dataset_generation
def generate_dataset(n_random=10):
    data = []

    for _ in range(n_random):
        data.append(generate_alert())

    return data

# Write to CSV
def write_alerts_to_csv(alerts, filename):
    fieldnames = [
        "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
        "dst_ip", "dst_port", "technique_id", "technique_name", "protocol", "infected_host", "stage"
    ]
    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for i, alert in enumerate(alerts, start=1):
            alert_row = {"alert_id": i, **alert}
            writer.writerow(alert_row)

def generate_alerts_stream(n_total, batch_size=100_000):
    generated = 0
    while generated < n_total:
        current_batch = min(batch_size, n_total - generated)
        batch = [generate_alert() for _ in range(current_batch)]
        yield batch
        generated += current_batch


def write_alerts_to_csv_streaming(n_total, filename, batch_size=100_000):
    fieldnames = [
        "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
        "dst_ip", "dst_port", "technique_id", "technique_name", "protocol", "infected_host", "stage"
    ]

    alert_id = 1
    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for batch in generate_alerts_stream(n_total, batch_size):
            rows = []
            for alert in batch:
                rows.append({"alert_id": alert_id, **alert})
                alert_id += 1
            writer.writerows(rows)
            print(f"Written {alert_id - 1:,} / {n_total:,} alerts")

# Run the generator
if __name__ == "__main__":
    print(FilePaths.FOLDER_PATH)
    start_all = time.time()
    print(f"Data Generation Start at: {0}", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    size = FilePaths.FILE_SIZE
    ip_os_map = {}
    alerts = generate_dataset(size)

    file_path = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"

    if not file_path.exists():
        file_path.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
        file_path.touch()  # creates empty file
        print(f"File created: {file_path}")

    write_alerts_to_csv_streaming(size, file_path, batch_size=10_000_000)
    end_all = time.time()
    print(f"Data Generation Done at: {0}", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")
