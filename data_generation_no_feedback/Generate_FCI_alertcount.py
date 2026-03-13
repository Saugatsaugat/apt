import random
import ipaddress
import csv
import time
from config.constants import FilePaths
import pandas as pd
from datetime import datetime, timedelta
import os

# region Dataset Generation Initialization
alert_types = [
    "disguised_exe_alert", "file_hash_alert", "email_attachment_alert",  # STAGE 0: INITIAL ACCESS
    "backdoor_alert", "powershell_exe_alert",  # STAGE 1: ESTABLISH FOOTHOLD
    "log_tamper_alert", "lolbins_alert", "process_injection_alert",  # STAGE 2: COVERING TRACKS
    "brute_force_alert", "credential_dump_alert",  # STAGE 3: PRIVILEGE ESCALATION
    "pass_hash_alert", "wmi_alert",  # STAGE 4: LATERAL MOVEMENT
    "compressed_encrypted_data_alert", "data_stage_alert",  # STAGE 5: DATA COLLECTION AND PREPARATION
    "dns_tunnel_alert", "tor_alert"  # STAGE 6: DATA EXFILTRATION
]

tor_server_list = [f"198.51.100.{i}" for i in range(1, 10)]
current_folder_name = "data_generation_no_feedback"
# endregion Dataset Generation Initialization

# region FCI Initialization

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name/ f"dataset_generated_{size}.csv"
OUTPUT_FILTERED = FilePaths.FOLDER_PATH / current_folder_name/ f"filtered_alerts_to_AC_{size}.csv"
if not OUTPUT_FILTERED.exists():
    OUTPUT_FILTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_FILTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_FILTERED}")

OUTPUT_CLUSTERED =  FilePaths.FOLDER_PATH / current_folder_name / f"clustered_dataset_{size}.csv"
if not OUTPUT_CLUSTERED.exists():
    OUTPUT_CLUSTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CLUSTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_CLUSTERED}")

OUTPUT_CLUSTERED_FILTERED =  FilePaths.FOLDER_PATH / current_folder_name / f"clustered_filtered_dataset_{size}.csv"
if not OUTPUT_CLUSTERED_FILTERED.exists():
    OUTPUT_CLUSTERED_FILTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CLUSTERED_FILTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_CLUSTERED_FILTERED}")

OUTPUT_CORRELATION =  FilePaths.FOLDER_PATH / current_folder_name / f"correlation_dataset_{size}.csv"
if not OUTPUT_CORRELATION.exists():
    OUTPUT_CORRELATION.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CORRELATION.touch()  # creates empty file
    print(f"File created: {OUTPUT_CORRELATION}")

PROCESSED_FILTERED_CLUSTER =  FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
if not PROCESSED_FILTERED_CLUSTER.exists():
    PROCESSED_FILTERED_CLUSTER.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    PROCESSED_FILTERED_CLUSTER.touch()  # creates empty file
    print(f"File created: {PROCESSED_FILTERED_CLUSTER}")

OVERLAPPED_STAGE_CORRECTION_CLUSTERED =  FilePaths.FOLDER_PATH / current_folder_name / f"overlapped_stage_correction_cluster_{size}.csv"
if not OVERLAPPED_STAGE_CORRECTION_CLUSTERED.exists():
    OVERLAPPED_STAGE_CORRECTION_CLUSTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OVERLAPPED_STAGE_CORRECTION_CLUSTERED.touch()  # creates empty file
    print(f"File created: {OVERLAPPED_STAGE_CORRECTION_CLUSTERED}")

CORRELATION_TIME = timedelta(days=7)
alerts_df = pd.read_csv(INPUT_FILE, engine='python')
alerts_df.columns = alerts_df.columns.str.strip()
alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'])
alerts_df = alerts_df.sort_values(by='timestamp').reset_index(drop=True)
t_detection_modules_alerts = pd.DataFrame(columns=alerts_df.columns)
clustered_dataset = []
correlation_dataset = []

# endregion FCI Initialization

# region Apt Alert Count Initialization

DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
df = pd.read_csv(DATASET)
grouped_cycles = {}
current_cycle = []
excluded_alert_types = ["nc_alert", "persistence_loop_alert"]

# endregion Apt Alert Count Initialization

# region Dataset Generation Code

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
    return (start + datetime.timedelta(seconds=random.randint(0, int((end - start).total_seconds())))).strftime(
        "%Y-%m-%d %H:%M:%S")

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
                        'compressed_encrypted_data_alert', 'data_stage_alert']:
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
def ip_to_mac(prefix: str, ip: str) -> str:
    digit_string = "".join("{:03d}".format(int(o)) for o in ip.split("."))
    # print(digit_string)
    last_24_bytes = ":".join(digit_string[i:i + 2] for i in range(6, 12, 2))
    return prefix + last_24_bytes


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


def get_os(ip):
    os_exists = ip_os_map.get(ip, False)
    if os_exists == False:
        os_exists = random.choice(["windows", "linux", "mac"])
        ip_os_map[ip] = os_exists
    return os_exists


def generate_alert():
    alert_type = random.choice(alert_types)
    timestamp = random_timestamp()
    src_ip = random_ip(campus=True)
    src_port = random.randint(49152, 65535)

    src_os = get_os(src_ip)
    # print(type(src_ip), src_ip)
    src_mac = ip_to_mac("AA:BB:CC:", src_ip)
    # print(src_mac)

    dst_ip = calculate_dst_ip(alert_type)
    dst_port = calculate_dst_port(alert_type)
    # dst_os = random.choice(["windows", "linux", "mac"])
    dst_os = get_os(dst_ip)
    dst_mac = ip_to_mac("XX:YY:ZZ:", dst_ip)

    stage = getStage(alert_type)
    infected_host = src_ip

    alert = {
        "alert_type": alert_type,
        "timestamp": timestamp,
        "src_ip": src_ip,
        "src_port": src_port,
        "src_os": src_os,
        "src_mac": src_mac,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "dst_os": dst_os,
        "dst_mac": dst_mac,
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
        "alert_id", "alert_type", "timestamp", "src_ip", "src_port", "src_os", "src_mac",
        "dst_ip", "dst_port", "dst_os", "dst_mac", "infected_host", "stage"
    ]
    with open(filename, mode='w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for i, alert in enumerate(alerts, start=1):
            alert_row = {"alert_id": i, **alert}
            writer.writerow(alert_row)

# endregion Dataset Generation Code

# region FCI Code

#AF
def alerts_filter(alerts_df):
    df_unique = alerts_df.drop_duplicates(
        subset=['src_ip', 'dst_ip', 'alert_type']
    )

    df_unique.to_csv(OUTPUT_FILTERED, index=False)
    print(f"AF completed: {len(df_unique)} unique alerts sent to AC.")
    return df_unique

def alerts_clustering(alerts_to_AC):
    from collections import defaultdict

    global clustered_dataset
    clustered_dataset = []

    # Mapping alert types to their APT step
    alert_steps = {
        "disguised_exe_alert": "S0", "file_hash_alert": "S0", "email_attachment_alert": "S0",
        "backdoor_alert": "S1", "powershell_exe_alert": "S1",
        "log_tamper_alert": "S2", "lolbins_alert": "S2", "process_injection_alert": "S2",
        "brute_force_alert": "S3", "credential_dump_alert": "S3",
        "pass_hash_alert": "S4", "wmi_alert": "S4",
        "compressed_encrypted_data_alert": "S5", "data_stage_alert": "S5",
        "dns_tunnel_alert": "S6", "tor_alert": "S6"
    }

    # index clusters by infected_host
    clusters_by_host = defaultdict(list)

    for new_alert in alerts_to_AC.itertuples(index=False):
        new_type = new_alert.alert_type
        new_time = new_alert.timestamp
        new_infected = getattr(new_alert, "infected_host", None)
        step = alert_steps.get(new_type)
        if step is None:
            continue

        added = False

        # Only check clusters belonging to same infected_host
        candidate_clusters = clusters_by_host[new_infected]

        for cluster in candidate_clusters:
            prev_alerts = [cluster.get(s) for s in ["S6","S5","S4","S3","S2","S1","S0"] if cluster.get(s) is not None]

            if not prev_alerts:
                continue

            last_alert = prev_alerts[0]
            last_time = last_alert["timestamp"]

            within_window = (
                new_time > last_time and
                (new_time - last_time) <= CORRELATION_TIME
            )

            if within_window:
                if (cluster.get(step) is not None) or (len(cluster) == 7):
                    break

                cluster[step] = {
                    "alert_type": new_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "src_os": new_alert.src_os,
                    "src_mac": new_alert.src_mac,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "dst_os": new_alert.dst_os,
                    "dst_mac": new_alert.dst_mac,
                    "infected_host": new_infected,
                    "stage": new_alert.stage,
                    "alert_id": getattr(new_alert, "alert_id", None)
                }

                added = True
                break

        if not added:
            cluster = {}
            cluster[step] = {
                    "alert_type": new_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "src_os": new_alert.src_os,
                    "src_mac": new_alert.src_mac,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "dst_os": new_alert.dst_os,
                    "dst_mac": new_alert.dst_mac,
                    "infected_host": new_infected,
                    "stage": new_alert.stage,
                    "alert_id": getattr(new_alert, "alert_id", None)
                }

            clustered_dataset.append(cluster)
            clusters_by_host[new_infected].append(cluster)

    print(f"AC completed: {len(clustered_dataset)} clusters formed.")

    pd.DataFrame(clustered_dataset).to_csv(OUTPUT_CLUSTERED, index=False)

    return clustered_dataset



# Check clustered dataset for overlapping observations and insert correct stage name (S1 or S6)
def overlapping_stage_name_correction(clustered_dataset):

    new_clustered_dataset = []
    for cluster in clustered_dataset:
        if len(cluster) == 7 and list(cluster.keys())[6] == "S2":
            key = list(cluster.keys())[6]
            cluster[key]["stage"] = 7
            new_clustered_dataset.append(cluster)
        else:
            new_clustered_dataset.append(cluster)


    print(f"Overlapping Stage Name Correction completed: {len(new_clustered_dataset)} clusters formed.")
    pd.DataFrame(new_clustered_dataset).to_csv(OVERLAPPED_STAGE_CORRECTION_CLUSTERED, index = False)
    return new_clustered_dataset


#Filter Alert Clustering
def filter_clustered_dataset(clustered_dataset):
    filtered_clustered_dataset = []

    for cluster in clustered_dataset:
        if len(cluster) == 1:
            if list(cluster.keys())[0] == "S0":
                filtered_clustered_dataset.append(cluster)
                continue
            else:
                continue

        keys = list(cluster.keys())
        valid_keys = [k for k in keys if isinstance(k, str) and k.startswith("S")]

        if valid_keys[0] in ["S1", "S2", "S3", "S4", "S5", "S6"]:
            continue

        decimals = [int(k[1]) for k in valid_keys]

        range_start_value = None
        if valid_keys[0] == "S0":
            range_start_value = 0

        range_end_value = len(valid_keys) - 1

        in_order = True
        for i in range(range_start_value, range_end_value):
            current = decimals[i]
            next_val = decimals[i+1]

            diff = (next_val - current)
            if diff !=1 :
                in_order = False
                break
        if in_order:
            filtered_clustered_dataset.append(cluster)

    print(f"AC Filter completed: {len(filtered_clustered_dataset)} clusters formed.")
    pd.DataFrame(filtered_clustered_dataset).to_csv(OUTPUT_CLUSTERED_FILTERED, index=False)

    return filtered_clustered_dataset

# Process filtered_cluster_alert
def process_filtered_cluster_alert(filtered_clustered_alert):
    processed_clustered_alert = []


    for cluster in filtered_clustered_alert:

        keys = list(cluster.keys())
        values = list(cluster.values())

        for i in range(len(keys)):
            processed_clustered_alert.append(values[i])

        if keys[len(keys)-1] != "S6":
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "nc_alert",
                "timestamp": "",
                "src_ip": "",
                "src_port": "",
                "src_os": "",
                "src_mac": "",
                "dst_ip": "",
                "dst_port": "",
                "dst_os": "",
                "dst_mac": "",
                "infected_host": "",
                "stage": 8
            })

    pd.DataFrame(processed_clustered_alert).to_csv(PROCESSED_FILTERED_CLUSTER, index = False)

# endregion FCI code

# region Apt Alert Count Code
def apt_alert_count():
    for index, row in df.iterrows():
        current_cycle.append(row)
        if row["alert_type"] in excluded_alert_types:
            alert_count = len(current_cycle)-1

            current_cycle_df = pd.DataFrame(current_cycle)
            grouped_cycles.setdefault(alert_count, []).append(current_cycle_df)

            current_cycle = []
            continue
        elif row["stage"] == 6 and len(current_cycle) == 7:
            current_cycle_df = pd.DataFrame(current_cycle)
            grouped_cycles.setdefault(7, []).append(current_cycle_df)

            current_cycle = []
            continue


    OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    for alert_count, cycles in grouped_cycles.items():
        combined_df = pd.concat(cycles)
        filename = f"{OUTPUT_DIR}/lifecycle_{alert_count}_alerts.csv"
        combined_df.to_csv(filename, index=False)
        print(f"Created: {filename}")

# endregion Apt Alert Count Code



# Run the generator
if __name__ == "__main__":
    start_all = time.time()

# region Dataset Generation Runner

    print("Dataset Generation Started..........")
    print(f"Data Generation Start at: {0}", start_all)
    ip_os_map = {}
    alerts = generate_dataset(size)

    file_path = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"

    if not file_path.exists():
        file_path.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
        file_path.touch()  # creates empty file
        print(f"File created: {file_path}")

    write_alerts_to_csv(alerts, file_path)
    end_all = time.time()
    print(f"Dataset Generation Done at: {0}", end_all)
    print(f"\nTotal runtime for Dataset Generation: {end_all - start_all:.3f} seconds")
# endregion Dataset Generation Runner

    print("\n\n*****************************************************************\n")

# region FCI Runner

    print("FCI Started..........")

    FCI_start_time = time.time()

    t0 = time.time()
    alerts_to_AC = alerts_filter(alerts_df)
    t1 = time.time()
    print(f"\nAF completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    alerts_to_AC = alerts_to_AC.sort_values(by='timestamp', ascending=True)
    clustered = alerts_clustering(alerts_to_AC)
    t1 = time.time()
    print(f"\nAC completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    overlapped_stage_name_corrected_clustered = overlapping_stage_name_correction(clustered)
    t1 = time.time()
    print(f"\nOverlapped Stage Name Correction Cluster completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    # print(clustered)
    filtered_clustered_dataset = filter_clustered_dataset(overlapped_stage_name_corrected_clustered)
    t1 = time.time()
    print(f"\nAC Filter completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    # print(clustered)
    process_filtered_cluster_alert(filtered_clustered_dataset)
    t1 = time.time()
    print(f"\nProcess Filtered Cluster completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    end_all = time.time()
    print(f"\nTotal FCI runtime: {end_all - FCI_start_time:.3f} seconds")
    print("\nFCI Ended.............")

# endregion FCI Runner

    print("\n\n*****************************************************************\n")

# region Apt Alert Count Runner
    start_time = time.time()
    apt_alert_count()
    stop_time = time.time()
    print(f"\nTotal Apt Alert Count runtime: {stop_time - start_time:.3f} seconds")
    print("\nFCI Ended.............\n")
    print("\n\n*****************************************************************\n")

# endregion Apt Alert Count Runner
    end_all = time.time()
    print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")


