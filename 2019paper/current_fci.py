import pandas as pd
from datetime import datetime, timedelta
import time
from collections import defaultdict, deque
from config.constants import FilePaths
import gc

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_{size}.csv"

OUTPUT_CLUSTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_dataset_{size}.csv"
PROCESSED_FILTERED_CLUSTER = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
FILTERED_CLUSTERED_DATA = FilePaths.FOLDER_PATH / current_folder_name / f"filtered_clustered_data_{size}.csv"

CORRELATION_TIME = timedelta(days=7).total_seconds()

output_files = [OUTPUT_CLUSTERED,FILTERED_CLUSTERED_DATA, PROCESSED_FILTERED_CLUSTER]

clustered_dataset = []


for file in output_files:
    if not file.exists():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
        print(f"Created: {file}")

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

# 1M rows:
def alerts_clustering(alerts_to_AC):
    clusters_by_host = defaultdict(deque)
    
    global clustered_dataset
    clustered_dataset = []

    columns = alerts_to_AC.columns.tolist()
    col_index = {c: i for i, c in enumerate(columns)}

    ts_idx = col_index["timestamp"]
    type_idx = col_index["alert_type"]
    host_idx = col_index["infected_host"]
    # technique_id_idx = col_index["technique_id"]
    # technique_name_idx = col_index["technique_name"]
    # protocol_idx = col_index["protocol"]
    # src_ip_idx = col_index["src_ip"]
    # src_port_idx = col_index["src_port"]
    # dst_ip_idx = col_index["dst_ip"]
    # dst_port_idx = col_index["dst_port"]
    stage_idx = col_index["stage"]
    alert_id_idx = col_index.get("alert_id", None)

    for row in alerts_to_AC.itertuples(index=False, name=None):
        new_type = row[type_idx]
        step = alert_steps.get(new_type)
        new_time = row[ts_idx]
        infected_host = row[host_idx]

        candidate_clusters = clusters_by_host[infected_host]

        while candidate_clusters:
            if (new_time - candidate_clusters[0]["last_time"]) > CORRELATION_TIME:
                candidate_clusters.popleft()
            else:
                break

        alert_data = {
            "alert_type": new_type,
            "timestamp": new_time,
            # "src_ip": row[src_ip_idx],
            # "src_port": row[src_port_idx],
            # "dst_ip": row[dst_ip_idx],
            # "dst_port": row[dst_port_idx],
            # "technique_id": row[technique_id_idx],
            # "technique_name": row[technique_name_idx],
            # "protocol": row[protocol_idx],
            "infected_host": infected_host,
            "stage": row[stage_idx],
            "alert_id": row[alert_id_idx] if alert_id_idx is not None else None,
        }
        added = False

        for cluster in reversed(candidate_clusters):
            steps = cluster["steps"]
            if step not in steps:
                steps[step] = alert_data
                added = True
                break
            else:
                if step == "S1" and "S7" not in steps:
                    alert_data["stage"] = 7
                    steps[step] = alert_data
                    added = True
                    break
                continue

        if not added:
            cluster = {"steps": {step: alert_data}, "last_time": new_time}
            candidate_clusters.append(cluster)
            clustered_dataset.append(cluster["steps"])
    return clustered_dataset

def filter_clustered_dataset(clustered_dataset):
    filtered_clustered_dataset = []
    for cluster in clustered_dataset:
        valid_keys = [
            k for k in cluster.keys()
            if isinstance(k, str) and k.startswith("S")
        ]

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
    print(f"AC Filter completed: {len(filtered_clustered_dataset):,}")
    pd.DataFrame(filtered_clustered_dataset).to_csv(FILTERED_CLUSTERED_DATA, index=False)
    return filtered_clustered_dataset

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
                # "src_ip": "",
                # "src_port": "",
                # "dst_ip": "",
                # "dst_port": "",
                # "technique_id": "",
                # "technique_name": "",
                # "protocol": "",
                "infected_host": "",
                "stage": 8
            })

        elif keys[0] == "S7" and len(keys) < 8:
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "persistence_loop_alert",
                "timestamp": "",
                # "src_ip": "",
                # "src_port": "",
                # "dst_ip": "",
                # "dst_port": "",
                # "technique_id": "",
                # "technique_name": "",
                # "protocol": "",
                "infected_host": "",
                "stage": 9
            })
    create_full_cluster_from_partial_clusters(pd.DataFrame(processed_clustered_alert))
    # pd.DataFrame(processed_clustered_alert).to_csv(PROCESSED_FILTERED_CLUSTER, index=False)

def create_full_cluster_from_partial_clusters(processed_clustered_alert):
    t0 = time.time()
    print(f"\nCreating Full cluster from partial clusters started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    valid_mask = processed_clustered_alert["alert_id"].notna() & (processed_clustered_alert["alert_id"] != "")
    needed_ids = set(processed_clustered_alert.loc[valid_mask, "alert_id"])

    chunks = []
    for chunk in pd.read_csv(
        INPUT_FILE, 
        chunksize=1_000_000, 
        usecols=["alert_id", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "technique_id", "technique_name", "protocol"]):
        
        matched = chunk[chunk["alert_id"].isin(needed_ids)]
        if not matched.empty:
            chunks.append(matched)
    
    extra = pd.concat(chunks, ignore_index=True) if chunks else pd.DataFrame(columns=["alert_id"])
    extra = extra.drop_duplicates(subset="alert_id", keep="first")
    
    extra_indexed = extra.set_index("alert_id")
    result = processed_clustered_alert.copy()

    for col in ["src_ip", "src_port", "dst_ip",  "dst_port", "technique_id", "technique_name", "protocol"]:
        result[col] = result["alert_id"].map(extra_indexed[col])
    
    pd.DataFrame(result).to_csv(PROCESSED_FILTERED_CLUSTER, index=False)
    t1 = time.time()
    print(f"\nCreating Full cluster from partial clusters completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, in {t1 - t0:.2f} sec")


'''
Main 
'''
if __name__ == "__main__":

    start_all = time.time()
    print(f"\nLoading dataset started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    alerts_df = pd.read_csv(
        INPUT_FILE,
        engine="pyarrow",
        usecols=["alert_id", "alert_type", "timestamp", "infected_host", "stage"],
        dtype={"timestamp": "int64"}
        )
    # alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"]).astype("int64")
    print(f"\nLoading dataset completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    print(f"\nAlert Clustering started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    t0 = time.time()
    clustered_dataset = alerts_clustering(alerts_df)
    t1 = time.time()
    print(f"Alert Clustering Completed in {t1 - t0:.2f} sec (elapsed total {t1 - start_all:.2f} sec)")

    print(f"\nDeleting alerts_df started at:{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    del alerts_df
    print(f"Deleting alerts_df ended at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    print(f"\nGC Collect started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    gc.collect()
    print(f"GC Collect ended at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    print(f"\nFilter cluster dataset started at:{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    t0 = time.time()
    filtered_dataset = filter_clustered_dataset(clustered_dataset)
    t1 = time.time()
    print(f"AC Filter Cluster Dataset completed at:{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} in {t1 - t0:.2f} sec")

    print(f"\nDeleting clustered_dataset and gc started at :{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    t0 = time.time()
    del clustered_dataset
    gc.collect()
    t1 = time.time()
    print(f"GC Collect completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')},  in {t1 - t0:.2f} sec")

    print(f"\nProcess Filtered Cluster started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} sec")
    t0 = time.time()
    process_filtered_cluster_alert(filtered_dataset)
    t1 = time.time()
    print(f"Process Filtered Cluster completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, in {t1 - t0:.2f} sec")

    print(f"\nDeleting filtered_clustered_dataset started at :{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    t0 = time.time()
    del filtered_dataset
    gc.collect()
    t1 = time.time()
    print(f"GC Collect completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')},  in {t1 - t0:.2f} sec")

    end_all = time.time()
    print(f"\nTotal runtime: {(end_all - start_all)} sec")

