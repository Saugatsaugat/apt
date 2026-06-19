import pandas as pd
from datetime import datetime, timedelta
import time
from collections import defaultdict, deque
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"

OUTPUT_CLUSTERED_FILTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_filtered_dataset_{size}.csv"
PROCESSED_FILTERED_CLUSTER = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"

CORRELATION_TIME = timedelta(days=7)

alert_steps = {
    "disguised_exe_alert": "S0",
    "file_hash_alert": "S0",
    "email_attachment_alert": "S0",

    "backdoor_alert": "S1",
    "powershell_exe_alert": "S1",

    "log_tamper_alert": "S2",
    "lolbins_alert": "S2",
    "process_injection_alert": "S2",

    "brute_force_alert": "S3",
    "credential_dump_alert": "S3",

    "pass_hash_alert": "S4",
    "wmi_alert": "S4",

    "compressed_encrypted_data_alert": "S5",
    "data_stage_alert": "S5",

    "dns_tunnel_alert": "S6",
    "tor_alert": "S6",

    "binary_modify_alert": "S7"
}

def process_streaming_pipeline(chunk_size=1_000_000):

    clusters_by_host = defaultdict(deque)

    for chunk_idx, alerts_df in enumerate(
        pd.read_csv(INPUT_FILE, chunksize=chunk_size, engine="pyarrow")
    ):

        print(f"\nProcessing chunk {chunk_idx + 1}\n")
        alerts_df.columns = alerts_df.columns.str.strip()
        alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"],  errors="coerce")

        print("\nAlert Filtering (AF) Starts.......\n")
        alerts_df = alerts_df.drop_duplicates(subset=["src_ip", "dst_ip", "alert_type", "timestamp"])
        alerts_df = alerts_df.sort_values(by="timestamp",kind="mergesort")
        print("Alert Filtering (AF) Completed\n")

        print("\nAlert Clustering (AC) Starts.......\n")
        clustered_dataset, clusters_by_host = alerts_clustering_streaming(alerts_df,clusters_by_host)
        print("Alert Clustering (AC) Completed\n")
        
        # print("\nOverlap Stage Name Correction Starts.......\n")
        # corrected = overlapping_stage_name_correction(clustered_dataset)
        # print("Overlap Stage Name Correction Completed\n")

        print("\nFilter Clustered Data Starts.......\n")
        filtered = filter_clustered_dataset(clustered_dataset)
        print("Filter Clustered Data Completed\n")

        print("\nProcess Filtered Clustered Data Starts.......\n")
        process_filtered_cluster_alert(filtered)
        print("Process Filtered Clustered Data Completed\n")

    print("\nSTREAMING PIPELINE COMPLETED")

# CLUSTERING (STATEFUL)
def alerts_clustering_streaming(alerts_to_AC, clusters_by_host):

    clustered_dataset = []

    columns = alerts_to_AC.columns.tolist()
    col_index = {c: i for i, c in enumerate(columns)}

    ts_idx = col_index["timestamp"]
    type_idx = col_index["alert_type"]
    host_idx = col_index["infected_host"]

    technique_id_idx = col_index["technique_id"]
    technique_name_idx = col_index["technique_name"]
    protocol_idx = col_index["protocol"]

    src_ip_idx = col_index["src_ip"]
    src_port_idx = col_index["src_port"]
    dst_ip_idx = col_index["dst_ip"]
    dst_port_idx = col_index["dst_port"]
    stage_idx = col_index["stage"]

    alert_id_idx = col_index.get("alert_id", None)

    for row in alerts_to_AC.itertuples(index=False, name=None):

        new_type = row[type_idx]
        step = alert_steps.get(new_type)
        if step is None:
            continue

        new_time = row[ts_idx]
        infected_host = row[host_idx]

        candidate_clusters = clusters_by_host[infected_host]

        # expire old clusters
        while candidate_clusters:
            if (new_time - candidate_clusters[0]["last_time"]) > CORRELATION_TIME:
                candidate_clusters.popleft()
            else:
                break

        alert_data = {
            "alert_type": new_type,
            "timestamp": new_time,
            "src_ip": row[src_ip_idx],
            "src_port": row[src_port_idx],
            "dst_ip": row[dst_ip_idx],
            "dst_port": row[dst_port_idx],
            "technique_id": row[technique_id_idx],
            "technique_name": row[technique_name_idx],
            "protocol": row[protocol_idx],
            "infected_host": infected_host,
            "stage": row[stage_idx],
            "alert_id": row[alert_id_idx] if alert_id_idx is not None else None,
        }

        added = False

        for cluster in reversed(candidate_clusters):
            steps = cluster["steps"]
            if len(steps) == 8:
                continue

            if step in steps:
                if step == "S1" and "S7" not in steps:
                    alert_data["stage"] = 7
                    steps[step] = alert_data
                    cluster["last_time"] = new_time
                    added = True
                    break
                continue
            else:
                steps[step] = alert_data
                cluster["last_time"] = new_time
                added = True
                break

        if not added:
            cluster = {
                "steps": {step: alert_data},
                "last_time": new_time
            }
            candidate_clusters.append(cluster)
            clustered_dataset.append(cluster["steps"])
    print("AC completed")
    return clustered_dataset, clusters_by_host

# OVERLAP CORRECTION
# def overlapping_stage_name_correction(clustered_dataset):
    # new_clustered_dataset = []
    # for cluster in clustered_dataset:
    #     keys = list(cluster.keys())
        
    #     # if keys[0] == "S1" and cluster["S1"]["alert_type"] in ["backdoor_alert", "powershell_exe_alert"]:
    #     #     cluster["S1"]["stage"] = 7
    #         # cluster["S7"] = cluster.pop("S1")

    #     if len(cluster) == 8 and keys[7] == "S1":
    #         cluster["S1"]["stage"] = 7
    #     new_clustered_dataset.append(cluster)

    # pd.DataFrame(new_clustered_dataset).to_csv(
    #     OVERLAPPED_STAGE_CORRECTION_CLUSTERED,
    #     index=False
    # )
    # print(f"Overlap correction completed")
    # return new_clustered_dataset

    # return clustered_dataset

# FILTER CLUSTERED DATA
def filter_clustered_dataset(clustered_dataset):

    filtered_clustered_dataset = []
    for cluster in clustered_dataset:
        valid_keys = [
            k for k in cluster.keys()
            if isinstance(k, str) and k.startswith("S")
        ]
        # if (not valid_keys) or (valid_keys[0] in ["S2", "S3", "S4", "S5", "S6"]) or (valid_keys[0] == "S1" and cluster["S1"]["stage"] == 1):
        #     continue
        if (not valid_keys) or (valid_keys[0] in ["S1", "S2", "S3", "S4", "S5", "S6"]):
            continue

        if len(valid_keys) == 1:
            if valid_keys[0] == "S0":
                filtered_clustered_dataset.append(cluster)
            continue
        decimals = [int(k[1]) for k in valid_keys]
        range_start_value = 0

        if valid_keys[0] == "S7":
            range_start_value = 1

        in_order = True
        
        for i in range(range_start_value, len(decimals) - 1):
            if (decimals[i + 1] - decimals[i]) != 1:
                in_order = False
                break
        if in_order:
            filtered_clustered_dataset.append(cluster)
    # pd.DataFrame(filtered_clustered_dataset).to_csv(
    #     OUTPUT_CLUSTERED_FILTERED,
    #     index=False
    # )
    return filtered_clustered_dataset

# PROCESS FILTERED CLUSTERED DTATA
def process_filtered_cluster_alert(filtered_clustered_alert):

    processed_clustered_alert = []
    for cluster in filtered_clustered_alert:
        keys = list(cluster.keys())
        values = list(cluster.values())
        processed_clustered_alert.extend(values)
        if keys[0] == "S0" and keys[-1] != "S7":
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "nc_alert",
                "timestamp": "",
                "src_ip": "",
                "src_port": "",
                "dst_ip": "",
                "dst_port": "",
                "technique_id": "",
                "technique_name": "",
                "protocol": "",
                "infected_host": "",
                "stage": 8
            })

        elif keys[0] == "S7" and len(keys) < 8:
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "persistence_loop_alert",
                "timestamp": "",
                "src_ip": "",
                "src_port": "",
                "dst_ip": "",
                "dst_port": "",
                "technique_id": "",
                "technique_name": "",
                "protocol": "",
                "infected_host": "",
                "stage": 9
            })

    df = pd.DataFrame(processed_clustered_alert)

    df.to_csv(PROCESSED_FILTERED_CLUSTER, mode="a", index=False, header=False)

# RUN
start = time.time()
process_streaming_pipeline(chunk_size=50_000_000)
print(f"\nDONE in {(time.time() - start)/60:.2f} minutes")