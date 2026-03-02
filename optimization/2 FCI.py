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
    global t_detection_modules_alerts
    alerts_to_AC = []

    for _, new_alert in alerts_df.iterrows():
        current_time = new_alert['timestamp']

        t_detection_modules_alerts = t_detection_modules_alerts[
            t_detection_modules_alerts['timestamp'] >= current_time - CORRELATION_TIME
        ]

        duplicate = (
            (t_detection_modules_alerts['src_ip'] == new_alert['src_ip']) &
            (t_detection_modules_alerts['dst_ip'] == new_alert['dst_ip']) &
            (t_detection_modules_alerts['alert_type'] == new_alert['alert_type'])
        ).any()

        if not duplicate:
            t_detection_modules_alerts.loc[len(t_detection_modules_alerts)] = new_alert
            alerts_to_AC.append(new_alert)

    df_to_AC = pd.DataFrame(alerts_to_AC)
    df_to_AC.to_csv(OUTPUT_FILTERED, index=False)
    print(f"AF completed: {len(df_to_AC)} unique alerts sent to AC.")
    return df_to_AC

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

    pd.DataFrame.from_records([{k: v['alert_type'] if v is not None else None for k, v in c.items()}
                               for c in filtered_clustered_dataset]).to_csv(OUTPUT_CLUSTERED_FILTERED, index=False)

    return filtered_clustered_dataset

# (CI)
def correlation_indexing(filtered_clustered_dataset):
    correlation_dataset = []

    for cluster in filtered_clustered_dataset:
        a0 = cluster.get("S0")
        a1 = cluster.get("S1")
        a2 = cluster.get("S2")
        a3 = cluster.get("S3")
        a4 = cluster.get("S4")
        a5 = cluster.get("S5")
        a6 = cluster.get("S6")
        a7 = cluster.get("S7")

        inf0 = a0["infected_host"] if a0 is not None else None
        inf1 = a1["infected_host"] if a1 is not None else None
        inf2 = a2["infected_host"] if a2 is not None else None
        inf3 = a3["infected_host"] if a3 is not None else None
        inf4 = a4["infected_host"] if a4 is not None else None
        inf5 = a5["infected_host"] if a5 is not None else None
        inf6 = a6["infected_host"] if a6 is not None else None
        inf7 = a7["infected_host"] if a7 is not None else None

        corr_01 = 1 if (a0 is not None and a1 is not None and (inf0 == inf1)) else 0
        corr_12 = 1 if (a1 is not None and a2 is not None and ((inf0 == inf2) or (inf1 == inf3))) else 0
        corr_23 = 1 if (a2 is not None and a3 is not None and ((inf0 == inf3) or (inf1 == inf3) or (inf2 == inf3))) else 0
        corr_34 = 1 if (a4 is not None and a3 is not None and (
                (inf0 == inf4) or (inf1 == inf4) or (inf2 == inf4) or (inf3 == inf4)
        )) else 0
        corr_45 = 1 if (a5 is not None and a4 is not None and (
                (inf0 == inf5) or (inf1 == inf5) or (inf2 == inf5) or (inf3 == inf5) or (inf4 == inf5)
        )) else 0
        corr_56 = 1 if (a6 is not None and a5 is not None and (
                (inf0 == inf6) or (inf1 == inf6) or (inf2 == inf6) or (inf3 == inf6) or (inf4 == inf6) or (inf5 == inf6)
        )) else 0
        corr_67 = 1 if (a7 is not None and a6 is not None and (
                (inf0 == inf7) or (inf1 == inf7) or (inf2 == inf7) or (inf3 == inf7) or (inf4 == inf7) or (inf5 == inf7) or (inf6 == inf7)
        )) else 0


        corrid = corr_01 + corr_12 + corr_23 + corr_34 + corr_45 + corr_56 + corr_67

        correlation_dataset.append({
            "S0": a0["alert_type"] if a0 is not None else None,
            "S0_id": a0["alert_id"] if a0 is not None and "alert_id" in a0 else None,

            "S1": a1["alert_type"] if a1 is not None else None,
            "S1_id": a1["alert_id"] if a1 is not None and "alert_id" in a1 else None,

            "S2": a2["alert_type"] if a2 is not None else None,
            "S2_id": a2["alert_id"] if a2 is not None and "alert_id" in a2 else None,

            "S3": a3["alert_type"] if a3 is not None else None,
            "S3_id": a3["alert_id"] if a3 is not None and "alert_id" in a3 else None,

            "S4": a4["alert_type"] if a4 is not None else None,
            "S4_id": a4["alert_id"] if a4 is not None and "alert_id" in a4 else None,

            "S5": a5["alert_type"] if a5 is not None else None,
            "S5_id": a5["alert_id"] if a5 is not None and "alert_id" in a5 else None,

            "S6": a6["alert_type"] if a6 is not None else None,
            "S6_id": a6["alert_id"] if a6 is not None and "alert_id" in a6 else None,

            "S7": a7["alert_type"] if a7 is not None else None,
            "S7_id": a7["alert_id"] if a7 is not None and "alert_id" in a7 else None,

            "corr_01": corr_01,
            "corr_12": corr_12,
            "corr_23": corr_23,
            "corr_34": corr_34,
            "corr_45": corr_45,
            "corr_56": corr_56,
            "corr_67": corr_67,
            "corr_id": corrid
        })

    df_corr = pd.DataFrame(correlation_dataset)
    df_corr.to_csv(OUTPUT_CORRELATION, index=False)
    print(f"CI completed: {len(df_corr)} clusters processed with correlation indices (with alert IDs).")
    return df_corr

if __name__ == "__main__":
    start_all = time.time()

    t0 = time.time()
    # alerts_to_AC = alerts_filter(alerts_df)
    t1 = time.time()
    print(f"\nAF completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    alerts_to_AC = pd.read_csv(OUTPUT_FILTERED)
    alerts_to_AC['timestamp'] = pd.to_datetime(alerts_to_AC['timestamp'])
    alerts_to_AC = alerts_to_AC.sort_values(by='timestamp', ascending=True)
    clustered = alerts_clustering(alerts_to_AC)
    t1 = time.time()
    print(f"\nAC completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    # print(clustered)
    filtered_clustered_dataset = filter_clustered_dataset(clustered)
    t1 = time.time()
    print(f"\nAC Filter completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    t0 = time.time()
    correlation_indexing(filtered_clustered_dataset)
    t1 = time.time()
    print(f"\nCI completed in {t1 - t0:.3f} seconds")
    print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    end_all = time.time()
    print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")

