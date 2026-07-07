import pandas as pd
from datetime import datetime, timedelta
import time
from collections import defaultdict, deque
from config.constants import FilePaths
import gc
import json

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_{size}.csv"

OUTPUT_CLUSTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_dataset_{size}.csv"
PROCESSED_FILTERED_CLUSTER = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"

CORRELATION_TIME = timedelta(days=7).total_seconds()

EXPIRE_FLUSH_BATCH = 50_000

output_files = [
    OUTPUT_CLUSTERED,
    PROCESSED_FILTERED_CLUSTER
]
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

clusters_by_host = defaultdict(deque)

def _flatten_cluster(infected_host, cluster):
    row = {
        "infected_host": infected_host,
        "first_time": cluster["first_time"],
    }
    for step, alert_data in cluster["steps"].items():
        for field, value in alert_data.items():
            row[f"{step}_{field}"] = value
    return row

def filter_and_save_cluster_by_host(new_timestamp):
    expired_rows = []

    for infected_host in list(clusters_by_host.keys()):
        host_clusters = clusters_by_host[infected_host]
        if not host_clusters:
            continue

        clusters_list = list(host_clusters)
        expire_upto = -1

        for i in range(len(clusters_list) - 1, -1, -1):
            first_time = clusters_list[i]["first_time"]
            if (new_timestamp - first_time) <= CORRELATION_TIME:
                continue
            else:
                expire_upto = i
                break

        if expire_upto == -1:
            continue

        expired = clusters_list[: expire_upto + 1]
        kept = clusters_list[expire_upto + 1:]

        expired_rows.extend(_flatten_cluster(infected_host, c) for c in expired)
        clusters_by_host[infected_host] = deque(kept)

        # if len(expired_rows) >= EXPIRE_FLUSH_BATCH:
        #     _flush_rows(expired_rows)
        #     expired_rows = []

    if expired_rows:
        _flush_rows(expired_rows)

def _flush_rows(rows):
    df = pd.DataFrame(rows)
    write_header = OUTPUT_CLUSTERED.stat().st_size == 0
    df.to_csv(OUTPUT_CLUSTERED, mode="a", header=write_header, index=False)

def flush_remaining_clusters():
    all_rows = []
    for infected_host, host_clusters in clusters_by_host.items():
        for cluster in host_clusters:
            all_rows.append(_flatten_cluster(infected_host, cluster))

    if all_rows:
        _flush_rows(all_rows)

    return len(all_rows)

# 1M rows:
def alerts_clustering(alerts_to_AC):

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
        new_time = row[ts_idx]
        infected_host = row[host_idx]
        host_clusters = clusters_by_host[infected_host]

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

        for cluster in reversed(host_clusters):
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
            host_clusters.append({"steps": {step: alert_data}, "first_time": new_time})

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

    return filtered_clustered_dataset

def process_filtered_cluster_alert(filtered_clustered_alert):
    processed_clustered_alert = []
    for cluster in filtered_clustered_alert:
        # keys = list(cluster.keys())
        # values = list(cluster.values())
        # processed_clustered_alert.extend(values)
        keys = [k for k in cluster.keys()
                if isinstance(k, str) and k.startswith("S") and pd.notna(cluster[k])]
        keys.sort(key=lambda k: int(k[1:]))

        for k in keys:
            val = cluster[k]
            if isinstance(val, str):
                val = json.loads(val)
            processed_clustered_alert.append(val)

        if not keys:
            continue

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

    pd.DataFrame(processed_clustered_alert).to_csv(
        PROCESSED_FILTERED_CLUSTER,
        index=False
    )
'''
Main 
'''
if __name__ == "__main__":
    start_all = time.time()
    print("\nLoading dataset in chunks...")

    CHUNK_SIZE = 1_000_000
    for chunk_no, alerts_df in enumerate(pd.read_csv(INPUT_FILE, dtype={"timestamp": "int64"}, chunksize=CHUNK_SIZE), start=1):
        # alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"]).astype("int64")
        print(f"\nProcessing Chunk {chunk_no}")
        print(f"Rows: {len(alerts_df):,}")
        if(chunk_no > 1):
            new_timestamp = alerts_df["timestamp"].iloc[0]
            print(f"cluster_by_host filtering started at: {time.time()}")
            filter_and_save_cluster_by_host(new_timestamp)
            print(f"cluster_by_host filtering ended at: {time.time()}")

        print(f"Alert Clustering started at: {time.time()}")
        t0 = time.time()
        alerts_clustering(alerts_df)
        t1 = time.time()
        print(f"Chunk {chunk_no} clustered/AC Completed in {t1 - t0:.2f} sec (elapsed total {t1 - start_all:.2f} sec)")
        print(f"Deleting alerts_df started at: {time.time()}")
        del alerts_df
        print(f"Deleting alerts_df ended at: {time.time()}")
        print(f"GC Collect started at: {time.time()}")
        gc.collect()
        print(f"GC Collect ended at: {time.time()}")

    t0 = time.time()
    print(f"Flushing remains of cluster_by_host started at: {time.time()}")
    flush_remaining_clusters()
    t1 = time.time()
    print(f"Flushing remains of cluster_by_host completed at {time.time()},  in: {t1 - t0:.2f} sec")

    t0 = time.time()
    print(f"Reading full clustered dataset for next step started at: {time.time()}")
    next_step_df = pd.read_csv(OUTPUT_CLUSTERED, dtype={"timestamp": "int64"})
    t1 = time.time()
    print(f"Reading full clustered dataset for next step completed at: {time.time()},  in: {t1 - t0:.2f} sec")
    print(f"Total clustered rows: {len(next_step_df):,}")

    t0 = time.time()
    filtered_clustered_dataset = filter_clustered_dataset(next_step_df)
    t1 = time.time()
    print(f"\nAC Filter completed in {t1 - t0:.2f} sec")
    print(datetime.now())

    print(f"\nDeleting next_step_df started at : {time.time()}")
    t0 = time.time()
    del next_step_df
    gc.collect()
    t1 = time.time()
    print(f"GC Collect completed at {time.time()},  in {t1 - t0:.2f} sec")

    t0 = time.time()
    process_filtered_cluster_alert(filtered_clustered_dataset)
    t1 = time.time()
    print(f"\nProcess Filtered Cluster completed in {t1 - t0:.2f} sec")
    print(datetime.now())

    end_all = time.time()
    print(f"\nTotal runtime: {(end_all - start_all)} sec")

