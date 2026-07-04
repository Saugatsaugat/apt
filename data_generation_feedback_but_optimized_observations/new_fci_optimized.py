import pandas as pd
from datetime import datetime, timedelta
import time
from collections import defaultdict, deque
from config.constants import FilePaths
import gc
import ast

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_{size}.csv"

OUTPUT_FILTERED = FilePaths.FOLDER_PATH / current_folder_name / f"filtered_alerts_to_AC_{size}.csv"
OUTPUT_CLUSTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_dataset_{size}.csv"
OUTPUT_CLUSTERED_FILTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_filtered_dataset_{size}.csv"
OUTPUT_CORRELATION = FilePaths.FOLDER_PATH / current_folder_name / f"correlation_dataset_{size}.csv"
PROCESSED_FILTERED_CLUSTER = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
OVERLAPPED_STAGE_CORRECTION_CLUSTERED = (
        FilePaths.FOLDER_PATH / current_folder_name / f"overlapped_stage_correction_cluster_{size}.csv"
)

CORRELATION_TIME = timedelta(days=7)

EXPIRE_FLUSH_BATCH = 50_000

output_files = [
    OUTPUT_FILTERED,
    OUTPUT_CLUSTERED,
    OUTPUT_CLUSTERED_FILTERED,
    OUTPUT_CORRELATION,
    PROCESSED_FILTERED_CLUSTER,
    OVERLAPPED_STAGE_CORRECTION_CLUSTERED,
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

_expired_buffer = []

def _flush_expired_buffer(force=False):
    global _expired_buffer
    if not _expired_buffer:
        return
    if not force and len(_expired_buffer) < EXPIRE_FLUSH_BATCH:
        return

    df = pd.DataFrame(_expired_buffer)
    write_header = not OUTPUT_CLUSTERED.exists() or OUTPUT_CLUSTERED.stat().st_size == 0
    df.to_csv(OUTPUT_CLUSTERED, mode="a", header=write_header, index=False)
    _expired_buffer = []

def _expire_one_cluster(cluster):
    row = dict(cluster["steps"])
    row["first_time"] = cluster["first_time"]
    _expired_buffer.append(row)
    if len(_expired_buffer) >= EXPIRE_FLUSH_BATCH:
        _flush_expired_buffer()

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
        step = "S" + str(row[stage_idx])
        new_time = row[ts_idx]
        infected_host = row[host_idx]
        host_clusters = clusters_by_host[infected_host]

        while host_clusters and (new_time - host_clusters[0]["first_time"]) > CORRELATION_TIME:
            _expire_one_cluster(host_clusters.popleft())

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

        if not host_clusters:
            del clusters_by_host[infected_host]

def flush_and_build_clustered_dataset():
    for host in list(clusters_by_host.keys()):
        host_clusters = clusters_by_host[host]
        while host_clusters:
            _expire_one_cluster(host_clusters.popleft())
        del clusters_by_host[host]

    _flush_expired_buffer(force=True)

    df = pd.read_csv(OUTPUT_CLUSTERED)
    df = df.sort_values("first_time").reset_index(drop=True)
    clustered_dataset = df.to_dict(orient="records")

    print(f"Total clusters: {len(clustered_dataset):,}")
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
    # pd.DataFrame(filtered_clustered_dataset).to_csv(
    #     OUTPUT_CLUSTERED_FILTERED,
    #     index=False
    # )
    print(f"AC Filter completed: {len(filtered_clustered_dataset):,}")

    return filtered_clustered_dataset

def process_filtered_cluster_alert(filtered_clustered_alert):
    processed_clustered_alert = []
    for cluster in filtered_clustered_alert:
        # keys = list(cluster.keys())
        # values = list(cluster.values())
        # processed_clustered_alert.extend(values)
        processed_clustered_alert = []
        for cluster in filtered_clustered_alert:
            keys = [k for k in cluster.keys()
                    if isinstance(k, str) and k.startswith("S") and pd.notna(cluster[k])]
            keys.sort(key=lambda k: int(k[1:]))

            for k in keys:
                val = cluster[k]
                if isinstance(val, str):
                    val = ast.literal_eval(val)
                processed_clustered_alert.append(val)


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


if __name__ == "__main__":
    start_all = time.time()
    print("\nLoading dataset in chunks...")

    CHUNK_SIZE = 1_000_000

    for chunk_no, alerts_df in enumerate(pd.read_csv(INPUT_FILE, chunksize=CHUNK_SIZE), start=1):
        alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"])
        print(f"\nProcessing Chunk {chunk_no}")
        print(f"Rows: {len(alerts_df):,}")

        t0 = time.time()
        alerts_clustering(alerts_df)
        t1 = time.time()
        print(f"Chunk {chunk_no} clustered in {t1 - t0:.2f} sec (elapsed total {t1 - start_all:.2f} sec)")
        print(datetime.now())

        del alerts_df
        gc.collect()

    # ----------------------------------------------------------------
    t0 = time.time()
    clustered_dataset = flush_and_build_clustered_dataset()
    t1 = time.time()
    print(f"\nFlush completed in {t1 - t0:.2f} sec")

    t0 = time.time()
    filtered_clustered_dataset = filter_clustered_dataset(clustered_dataset)
    t1 = time.time()
    print(f"\nAC Filter completed in {t1 - t0:.2f} sec")
    print(datetime.now())

    t0 = time.time()
    process_filtered_cluster_alert(filtered_clustered_dataset)
    t1 = time.time()
    print(f"\nProcess Filtered Cluster completed in {t1 - t0:.2f} sec")
    print(datetime.now())

    end_all = time.time()
    print(f"\nTotal runtime: {(end_all - start_all)} sec")