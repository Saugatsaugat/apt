import pandas as pd
from datetime import datetime, timedelta
import time
from config.constants import FilePaths


size = FilePaths.FILE_SIZE
# size = FilePaths.FILE_SIZE  # File size
INPUT_FILE = FilePaths.FOLDER_PATH / f"dataset_generated_{size}.csv"
OUTPUT_FILTERED = FilePaths.FOLDER_PATH / f"filtered_alerts_to_AC_{size}.csv"
if not OUTPUT_FILTERED.exists():
    OUTPUT_FILTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_FILTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_FILTERED}")

OUTPUT_CLUSTERED =  FilePaths.FOLDER_PATH / f"clustered_dataset_{size}.csv"
if not OUTPUT_CLUSTERED.exists():
    OUTPUT_CLUSTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CLUSTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_CLUSTERED}")

OUTPUT_CLUSTERED_FILTERED =  FilePaths.FOLDER_PATH / f"clustered_filtered_dataset_{size}.csv"
if not OUTPUT_CLUSTERED_FILTERED.exists():
    OUTPUT_CLUSTERED_FILTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CLUSTERED_FILTERED.touch()  # creates empty file
    print(f"File created: {OUTPUT_CLUSTERED_FILTERED}")

OUTPUT_CORRELATION =  FilePaths.FOLDER_PATH / f"correlation_dataset_{size}.csv"
if not OUTPUT_CORRELATION.exists():
    OUTPUT_CORRELATION.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_CORRELATION.touch()  # creates empty file
    print(f"File created: {OUTPUT_CORRELATION}")

PROCESSED_FILTERED_CLUSTER =  FilePaths.FOLDER_PATH / f"processed_filtered_cluster_{size}.csv"
if not PROCESSED_FILTERED_CLUSTER.exists():
    PROCESSED_FILTERED_CLUSTER.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    PROCESSED_FILTERED_CLUSTER.touch()  # creates empty file
    print(f"File created: {PROCESSED_FILTERED_CLUSTER}")

OVERLAPPED_STAGE_CORRECTION_CLUSTERED =  FilePaths.FOLDER_PATH / f"overlapped_stage_correction_cluster_{size}.csv"
if not OVERLAPPED_STAGE_CORRECTION_CLUSTERED.exists():
    OVERLAPPED_STAGE_CORRECTION_CLUSTERED.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OVERLAPPED_STAGE_CORRECTION_CLUSTERED.touch()  # creates empty file
    print(f"File created: {OVERLAPPED_STAGE_CORRECTION_CLUSTERED}")



CORRELATION_TIME = timedelta(days=7)

alerts_df = pd.read_csv(INPUT_FILE, engine='python')
alerts_df.columns = alerts_df.columns.str.strip()
# alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'], unit='s')
alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'])
alerts_df = alerts_df.sort_values(by='timestamp').reset_index(drop=True)

t_detection_modules_alerts = pd.DataFrame(columns=alerts_df.columns)
clustered_dataset = []
correlation_dataset = []

#AF
def alerts_filter(alerts_df):
    df_unique = alerts_df.drop_duplicates(
        subset=['src_ip', 'dst_ip', 'alert_type']
    )

    df_unique.to_csv(OUTPUT_FILTERED, index=False)
    print(f"AF completed: {len(df_unique)} unique alerts sent to AC.")
    return df_unique
    # global t_detection_modules_alerts
    # alerts_to_AC = []
    #
    # for _, new_alert in alerts_df.iterrows():
    #     # current_time = new_alert['timestamp']
    #     #
    #     # t_detection_modules_alerts = t_detection_modules_alerts[
    #     #     t_detection_modules_alerts['timestamp'] >= current_time - CORRELATION_TIME
    #     # ]
    #
    #     duplicate = (
    #         (t_detection_modules_alerts['src_ip'] == new_alert['src_ip']) &
    #         (t_detection_modules_alerts['dst_ip'] == new_alert['dst_ip']) &
    #         (t_detection_modules_alerts['alert_type'] == new_alert['alert_type'])
    #     ).any()
    #
    #     if not duplicate:
    #         t_detection_modules_alerts.loc[len(t_detection_modules_alerts)] = new_alert
    #         alerts_to_AC.append(new_alert)
    #
    # df_to_AC = pd.DataFrame(alerts_to_AC)
    # df_to_AC.to_csv(OUTPUT_FILTERED, index=False)
    # print(f"AF completed: {len(df_to_AC)} unique alerts sent to AC.")
    # return df_to_AC

def alerts_clustering(alerts_to_AC):
    from collections import defaultdict

    global clustered_dataset
    clustered_dataset = []

    # Mapping alert types to their APT step
    alert_steps = {
        "disguised_exe_alert": "S0", "file_hash_alert": "S0", "domain_alert": "S0", "email_attachment_alert": "S0",
        "unauth_file_registry_alert": "S1", "dll_hijack_alert": "S1", "backdoor_alert": "S1", "powershell_exe_alert": "S1",
        "log_tamper_alert": "S2", "obfuscated_call_alert": "S2", "lolbins_alert": "S2", "process_injection_alert": "S2",
        "brute_force_alert": "S3", "credential_dump_alert": "S3",
        "pass_hash_alert": "S4", "wmi_alert": "S4", "rdp_alert": "S4",
        "large_file_access_alert": "S5", "compressed_encrypted_data_alert": "S5", "data_stage_alert": "S5",
        "smtp_alert": "S6", "dns_tunnel_alert": "S6", "tor_alert": "S6",
        "binary_modify_alert": "S7"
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
            prev_alerts = [cluster.get(s) for s in ["S7","S6","S5","S4","S3","S2","S1","S0"] if cluster.get(s) is not None]

            if not prev_alerts:
                continue

            last_alert = prev_alerts[0]
            last_time = last_alert["timestamp"]

            within_window = (
                new_time > last_time and
                (new_time - last_time) <= CORRELATION_TIME
            )

            if within_window:
                if (cluster.get(step) is not None) or (len(cluster) == 8):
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

    # pd.DataFrame.from_records([
    #     {k: v['alert_type'] if v is not None else None for k, v in c.items()}
    #     for c in clustered_dataset
    # ]).to_csv(OUTPUT_CLUSTERED, index=False)
    pd.DataFrame(clustered_dataset).to_csv(OUTPUT_CLUSTERED, index=False)

    return clustered_dataset



# Check clustered dataset for overlapping observations and insert correct stage name (S2 or S7)
def overlapping_stage_name_correction(clustered_dataset):

    new_clustered_dataset = []
    for cluster in clustered_dataset:
        if len(cluster) < 6:
            new_clustered_dataset.append(cluster)
            continue

        if len(cluster) > 7 and  list(cluster.keys())[7] == "S2":
            key = list(cluster.keys())[7]
            cluster[key]["stage"] = 7
            new_clustered_dataset.append(cluster)
            continue

        elif len(cluster) > 6 and list(cluster.keys())[6] == "S2" and cluster["S2"].get("alert_type") in ["powershell_exe_alert", "backdoor_alert"]:
            key = list(cluster.keys())[6]
            cluster[key]["stage"] = 7
            new_clustered_dataset.append(cluster)
            continue


    print(f"Overlapping Stage Name Correction completed: {len(new_clustered_dataset)} clusters formed.")
    pd.DataFrame(new_clustered_dataset).to_csv(OVERLAPPED_STAGE_CORRECTION_CLUSTERED, index = False)
    return new_clustered_dataset


#Filter Alert Clustering
def filter_clustered_dataset(clustered_dataset):
    filtered_clustered_dataset = []

    # clustered_dataset = [
    #     dict(sorted(cluster.items()))
    #     for cluster in clustered_dataset
    # ]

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
        elif valid_keys[0] == "S7":
            if valid_keys[1] == "S0":
                continue
            range_start_value = 1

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

    # pd.DataFrame.from_records([{k: v['alert_type'] if v is not None else None for k, v in c.items()}
    #                            for c in filtered_clustered_dataset]).to_csv(OUTPUT_CLUSTERED_FILTERED, index=False)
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

        if keys[len(keys)-1] != "S7":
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
        elif keys[len(keys)-1] == "S7" and keys[0] == "S7":
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "persistence_loop_alert",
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
                "stage": 9
            })

    pd.DataFrame(processed_clustered_alert).to_csv(PROCESSED_FILTERED_CLUSTER, index = False)


############################################
start_all = time.time()

t0 = time.time()
alerts_to_AC = alerts_filter(alerts_df)
t1 = time.time()
print(f"\nAF completed in {t1 - t0:.3f} seconds")
print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

t0 = time.time()
# alerts_to_AC = pd.read_csv(OUTPUT_FILTERED)
# alerts_to_AC['timestamp'] = pd.to_datetime(alerts_to_AC['timestamp'])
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
print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")

