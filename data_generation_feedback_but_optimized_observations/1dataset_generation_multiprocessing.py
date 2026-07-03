import random
import ipaddress
import csv
import time
from config.constants import FilePaths
import datetime
import multiprocessing as mp
import os
import subprocess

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

def random_timestamp():
    start = datetime.datetime(2025, 8, 1)
    end = datetime.datetime(2026, 3, 31, 23, 59, 59)
    return (start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).strftime("%Y-%m-%d %H:%M:%S")

    # return (start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).isoformat()
    # return int((start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).timestamp())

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

FIELDNAMES = [
    "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
    "dst_ip", "dst_port", "technique_id", "technique_name",
    "protocol", "infected_host", "stage"
]

def generate_alert_row():
    alert_type = random.choice(alert_types)
    timestamp = random_timestamp()
    src_ip = random_ip(campus=True)
    src_port = random.randint(49152, 65535)
    dst_ip = calculate_dst_ip(alert_type)
    dst_port = calculate_dst_port(alert_type)

    return [
        timestamp, alert_type, src_ip, src_port,
        dst_ip, dst_port,
        technique_id_map[alert_type], technique_name_map[alert_type],
        protocol_map[alert_type], src_ip, getStage(alert_type)
    ]

def worker(args):
    n_rows, filepath, seed = args
    random.seed(seed)
    with open(filepath, "w", newline="", buffering=1024 * 1024) as f:
        writer = csv.writer(f)
        for _ in range(n_rows):
            writer.writerow(generate_alert_row())
    return filepath

def concat_files(part_files, merged_path):
    with open(merged_path, "wb") as outfile:
        for pf in part_files:
            with open(pf, "rb") as infile:
                while True:
                    buf = infile.read(1024 * 1024 * 8)
                    if not buf:
                        break
                    outfile.write(buf)
            os.remove(pf)

def external_sort_by_timestamp(merged_path, sorted_path, tmp_dir, mem_buffer="8G", n_threads=20):
    subprocess.run([
        "sort",
        "-t", ",",
        "-k", "1,1",
        "-S", mem_buffer,
        "--parallel", str(n_threads),
        "--temporary-directory", str(tmp_dir),
        "-o", str(sorted_path),
        str(merged_path)
    ], check=True)

def add_ids_and_header(sorted_path, final_path):
    with open(sorted_path, "r", newline="") as infile, \
         open(final_path, "w", newline="", buffering=1024 * 1024) as outfile:
        reader = csv.reader(infile)
        writer = csv.writer(outfile)
        writer.writerow(FIELDNAMES)
        for i, row in enumerate(reader, start=1):
            writer.writerow([i] + row)

if __name__ == "__main__":
    start_all = time.time()

    TOTAL = 500_000_000
    N_WORKERS = 20

    out_dir = FilePaths.FOLDER_PATH / "data_generation_feedback_but_optimized_observations"
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = out_dir / "sort_tmp"
    tmp_dir.mkdir(exist_ok=True)

    merged_path = out_dir / "_merged_unsorted.csv"
    sorted_path = out_dir / "_sorted_no_id.csv"
    final_path = out_dir / f"dataset_generated_{TOTAL}.csv"

    chunk = TOTAL // N_WORKERS
    tasks = []
    for i in range(N_WORKERS):
        n_rows = TOTAL - chunk * (N_WORKERS - 1) if i == N_WORKERS - 1 else chunk
        tasks.append((n_rows, out_dir / f"_part_{i}.csv", random.randint(0, 2**32 - 1)))

    print("Generating...")
    with mp.Pool(N_WORKERS) as pool:
        part_files = pool.map(worker, tasks)

    print("Concatenating...")
    concat_files(part_files, merged_path)

    print("Sorting by timestamp...")
    external_sort_by_timestamp(merged_path, sorted_path, tmp_dir)
    os.remove(merged_path)

    print("Assigning IDs and writing final file...")
    add_ids_and_header(sorted_path, final_path)
    os.remove(sorted_path)
    tmp_dir.rmdir()

    print(f"Total runtime: {time.time() - start_all:.3f} seconds")