import pandas as pd
from datetime import datetime, timedelta
import time
from collections import defaultdict, deque
import gc

INPUT_FILE = "missing_elementary_alerts.csv"

OUTPUT_CLUSTERED             = "clustered_dataset.csv"
PROCESSED_FILTERED_CLUSTER   = "processed_filtered_cluster.csv"
FILTERED_CLUSTERED_DATA      = "filtered_clustered_data.csv"

CORRELATION_TIME = timedelta(days=7).total_seconds()

clustered_dataset = []

alert_steps = {
    "disguised_exe_alert":             "S0",
    "file_hash_alert":                 "S0",
    "email_attachment_alert":          "S0",
    "backdoor_alert":                  "S1",
    "powershell_exe_alert":            "S1",
    "log_tamper_alert":                "S2",
    "lolbins_alert":                   "S2",
    "process_injection_alert":         "S2",
    "brute_force_alert":               "S3",
    "credential_dump_alert":           "S3",
    "pass_hash_alert":                 "S4",
    "wmi_alert":                       "S4",
    "compressed_encrypted_data_alert": "S5",
    "data_stage_alert":                "S5",
    "dns_tunnel_alert":                "S6",
    "tor_alert":                       "S6",
    "binary_modify_alert":             "S7",
}


def alerts_clustering(alerts_to_AC):
    clusters_by_host = defaultdict(deque)
    global clustered_dataset
    clustered_dataset = []

    col_index = {c: i for i, c in enumerate(alerts_to_AC.columns.tolist())}
    ts_idx       = col_index["timestamp"]
    type_idx     = col_index["alert_type"]
    host_idx     = col_index["infected_host"]
    stage_idx    = col_index["stage"]
    alert_id_idx = col_index.get("alert_id", None)

    for row in alerts_to_AC.itertuples(index=False, name=None):
        new_type = row[type_idx]
        step     = alert_steps.get(new_type)

        if step is None:
            continue

        new_time      = row[ts_idx]
        infected_host = row[host_idx]
        candidates    = clusters_by_host[infected_host]

        while candidates and (new_time - candidates[0]["last_time"]) > CORRELATION_TIME:
            candidates.popleft()

        alert_data = {
            "alert_type":   new_type,
            "timestamp":    new_time,
            "infected_host": infected_host,
            "stage":        row[stage_idx],
            "alert_id":     row[alert_id_idx] if alert_id_idx is not None else None,
        }
        added = False

        for cluster in reversed(candidates):
            steps = cluster["steps"]

            if step not in steps:
                # Normal case: stage not yet seen — add it.
                steps[step]          = alert_data
                cluster["last_time"] = new_time
                added                = True
                break

            if step == "S1" and "S7" not in steps and len(steps) == 7:
                alert_data_s7          = dict(alert_data)
                alert_data_s7["stage"] = 7
                steps["S7"]            = alert_data_s7
                cluster["last_time"]   = new_time
                added                  = True
                break

            continue

        if not added:
            cluster = {"steps": {step: alert_data}, "last_time": new_time}
            candidates.append(cluster)
            clustered_dataset.append(cluster["steps"])

    pd.DataFrame(clustered_dataset).to_csv(OUTPUT_CLUSTERED, index=False)
    print(f"AC completed: {len(clustered_dataset):,} clusters formed")
    return clustered_dataset


def filter_clustered_dataset(clustered_dataset):
    filtered_clustered_dataset = []
    for cluster in clustered_dataset:
        valid_keys = [
            k for k in cluster.keys()
            if isinstance(k, str) and k.startswith("S")
        ]

        if (not valid_keys) or (valid_keys[0] in ["S1", "S2", "S3", "S4", "S5", "S6", "S8", "S9"]):
            continue

        if valid_keys[0] == "S7" and len(valid_keys) > 1 and valid_keys[1] in ["S0", "S1"]:
            continue

        if len(valid_keys) == 1:
            if valid_keys[0] == "S0":
                filtered_clustered_dataset.append(cluster)
            continue

        decimals         = [int(k[1]) for k in valid_keys]
        range_start_value = 1 if valid_keys[0] == "S7" else 0
        in_order         = True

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
        keys   = list(cluster.keys())
        values = list(cluster.values())
        processed_clustered_alert.extend(values)

        if keys[0] == "S0" and keys[-1] != "S7":
            processed_clustered_alert.append({
                "alert_id": "", "alert_type": "nc_alert", "timestamp": "",
                "infected_host": "", "stage": 8,
            })
        elif keys[0] == "S7" and len(keys) < 8:
            processed_clustered_alert.append({
                "alert_id": "", "alert_type": "persistence_loop_alert", "timestamp": "",
                "infected_host": "", "stage": 9,
            })

    create_full_cluster_from_partial_clusters(pd.DataFrame(processed_clustered_alert))


def create_full_cluster_from_partial_clusters(processed_clustered_alert):
    t0 = time.time()
    print(f"\nCreating Full cluster from partial clusters started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    valid_mask = processed_clustered_alert["alert_id"].notna() & (processed_clustered_alert["alert_id"] != "")
    needed_ids = set(processed_clustered_alert.loc[valid_mask, "alert_id"])

    chunks = []
    for chunk in pd.read_csv(
            INPUT_FILE,
            chunksize=1_000_000,
            usecols=["alert_id", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port"]):
        matched = chunk[chunk["alert_id"].isin(needed_ids)]
        if not matched.empty:
            chunks.append(matched)

    extra = pd.concat(chunks, ignore_index=True) if chunks else pd.DataFrame(columns=["alert_id"])
    extra = extra.drop_duplicates(subset="alert_id", keep="first")
    extra_indexed = extra.set_index("alert_id")

    result = processed_clustered_alert.copy()
    for col in ["src_ip", "src_port", "dst_ip", "dst_port"]:
        result[col] = result["alert_id"].map(extra_indexed[col])

    result.to_csv(PROCESSED_FILTERED_CLUSTER, index=False)
    t1 = time.time()
    print(f"\nCreating Full cluster completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, in {t1 - t0:.2f} sec")


if __name__ == "__main__":
    start_all = time.time()
    print(f"\nLoading dataset started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    alerts_df = pd.read_csv(
        INPUT_FILE,
        engine="pyarrow",
        usecols=["alert_id", "alert_type", "timestamp", "infected_host", "stage"],
        dtype={"timestamp": "int64"},
    )

    print(f"\nLoading dataset completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    t0 = time.time()
    print(f"\nAlert Clustering started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    clustered_dataset = alerts_clustering(alerts_df)
    t1 = time.time()
    print(f"Alert Clustering completed in {t1 - t0:.2f} sec")

    del alerts_df; gc.collect()

    t0 = time.time()
    print(f"\nFilter cluster dataset started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    filtered_dataset = filter_clustered_dataset(clustered_dataset)
    t1 = time.time()
    print(f"AC Filter completed in {t1 - t0:.2f} sec")

    del clustered_dataset; gc.collect()

    t0 = time.time()
    print(f"\nProcess Filtered Cluster started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    process_filtered_cluster_alert(filtered_dataset)
    t1 = time.time()
    print(f"Process Filtered Cluster completed in {t1 - t0:.2f} sec")

    del filtered_dataset; gc.collect()

    end_all = time.time()
    print(f"\nTotal runtime: {end_all - start_all:.2f} sec")