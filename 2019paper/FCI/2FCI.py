import pandas as pd
from datetime import datetime, timedelta
import time
from config.constants import FilePaths


size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"

# size = FilePaths.FILE_SIZE  # File size
INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name/ f"dataset_{size}.csv"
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



CORRELATION_TIME = timedelta(days=7).total_seconds()

alerts_df = pd.read_csv(INPUT_FILE, engine='python')
alerts_df.columns = alerts_df.columns.str.strip()

alerts_df['timestamp'] = alerts_df['timestamp']

alerts_df = alerts_df.sort_values(by='timestamp').reset_index(drop=True)

t_detection_modules_alerts = pd.DataFrame(columns=alerts_df.columns)
clustered_dataset = []
correlation_dataset = []


def alert_clustering(alerts_to_AC):
    from collections import defaultdict

    global clustered_dataset
    clustered_dataset = []

    # Mapping alert types to their APT step
    alert_steps = {
        "disguised_exe_alert": "S0", "hash_alert": "S0", "domain_alert": "S0",
        "ip_alert": "S1", "ssl_alert": "S1", "domain_flux_alert": "S1",
        "brute_force_alert": "S2", "pass_hash_alert": "S2",
        "scan_alert": "S3",
        "tor_alert": "S4"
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
            prev_alerts = [cluster.get(s) for s in ["S4","S3","S2","S1","S0"] if cluster.get(s) is not None]

            if not prev_alerts:
                continue

            last_alert = prev_alerts[0]
            last_time = last_alert["timestamp"]

            within_window = (
                new_time > last_time and
                (new_time - last_time) <= CORRELATION_TIME
            )

            if within_window:
                if (cluster.get(step) is not None) or (len(cluster) == 5):
                    break

                cluster[step] = {
                    "alert_id": getattr(new_alert, "alert_id", None),
                    "alert_type": new_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "infected_host": new_infected,
                    "stage": new_alert.stage
                }

                added = True
                break

        if not added:
            cluster = {}
            cluster[step] = {
                    "alert_id": getattr(new_alert, "alert_id", None),
                    "alert_type": new_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "infected_host": new_infected,
                    "stage": new_alert.stage    
                }

            clustered_dataset.append(cluster)
            clusters_by_host[new_infected].append(cluster)

    print(f"AC completed: {len(clustered_dataset)} clusters formed.")

    pd.DataFrame(clustered_dataset).to_csv(OUTPUT_CLUSTERED, index=False)

    return clustered_dataset

#Filter Alert Clustering
def cluster_filtering(clustered_dataset):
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

        if valid_keys[0] in ["S1", "S2", "S3", "S4"]:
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
def add_non_complete_alert(filtered_clustered_alert):
    processed_clustered_alert = []


    for cluster in filtered_clustered_alert:

        keys = list(cluster.keys())
        values = list(cluster.values())

        for i in range(len(keys)):
            processed_clustered_alert.append(values[i])

        if keys[len(keys)-1] != "S4":
            processed_clustered_alert.append({
                "alert_id": "",
                "alert_type": "nc_alert",
                "timestamp": "",
                "src_ip": "",
                "src_port": "",
                "dst_ip": "",
                "dst_port": "",
                "infected_host": "",
                "stage": "S5"
            })

    pd.DataFrame(processed_clustered_alert).to_csv(PROCESSED_FILTERED_CLUSTER, index = False)


############################################
start_all = time.time()
t0 = time.time()
clustered = alert_clustering(alerts_df)
t1 = time.time()
print(f"\nAC completed in {t1 - t0:.3f} seconds")
print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

t0 = time.time()
filtered_clustered_dataset = cluster_filtering(clustered)
t1 = time.time()
print(f"\nAC Filter completed in {t1 - t0:.3f} seconds")
print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

t0 = time.time()
# print(clustered)
add_non_complete_alert(filtered_clustered_dataset)
t1 = time.time()
print(f"\nProcess Filtered Cluster completed in {t1 - t0:.3f} seconds")
print("Current date and time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

end_all = time.time()
print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")

