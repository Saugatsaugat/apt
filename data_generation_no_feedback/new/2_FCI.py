import pandas as pd
from datetime import timedelta
import time
from collections import defaultdict
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/new/data/"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated.csv"
GROUND_TRUTH_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"ground_truth.csv"

OUTPUT_FILTERED = FilePaths.FOLDER_PATH / current_folder_name / f"filtered_alerts_to_AC.csv"
OUTPUT_CLUSTERED = FilePaths.FOLDER_PATH / current_folder_name / f"clustered_dataset.csv"
OUTPUT_CORRELATION = FilePaths.FOLDER_PATH / current_folder_name / f"correlation_dataset.csv"
OUTPUT_EVALUATION = FilePaths.FOLDER_PATH / current_folder_name / f"evaluation.csv"
OUTPUT_FINAL_DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster.csv"

for p in (OUTPUT_FILTERED, OUTPUT_CLUSTERED, OUTPUT_CORRELATION, OUTPUT_EVALUATION, OUTPUT_FINAL_DATASET):
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch()
        print(f"File created: {p}")

CORRELATION_TIME = timedelta(days=7)
N_STAGES = 7
FINAL_REAL_STAGE = N_STAGES - 1
NC_STEP_LABEL = f"S{N_STAGES}"

alerts_df = pd.read_csv(INPUT_FILE, engine='python')
alerts_df.columns = alerts_df.columns.str.strip()
alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'])
alerts_df = alerts_df.sort_values(by='timestamp').reset_index(drop=True)

def alert_filter(alerts_df):
    df_unique = alerts_df.drop_duplicates(
        subset=['src_ip', 'dst_ip', 'alert_type', 'timestamp']
    )
    df_unique.to_csv(OUTPUT_FILTERED, index=False)
    print(f"AF completed: {len(df_unique)} unique alerts sent to AC.")
    return df_unique

def alert_clustering(alerts_to_AC):

    clusters_by_host = defaultdict(list)
    clustered_dataset = []
    events_log = []

    for new_alert in alerts_to_AC.itertuples(index=False):
        new_stage = int(new_alert.stage)
        new_time = new_alert.timestamp
        new_infected = getattr(new_alert, "infected_host", None)

        candidate_clusters = clusters_by_host[new_infected]
        added = False

        for cluster in candidate_clusters:
            stages_present = sorted(cluster.keys())
            last_stage = stages_present[-1]
            first_time = cluster[stages_present[0]]["timestamp"]

            within_window = (new_time > first_time) and ((new_time - first_time) <= CORRELATION_TIME)
            forward_progress = new_stage > last_stage

            if within_window and forward_progress:
                cluster[new_stage] = {
                    "alert_id": getattr(new_alert, "alert_id", None),
                    "alert_type": new_alert.alert_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "technique_id": new_alert.technique_id,
                    "technique_name": new_alert.technique_name,
                    "protocol": new_alert.protocol,
                    "infected_host": new_infected,
                    "stage": new_stage,
                }
                added = True

                n = len(cluster)
                event_type = "apt_full_scenario_alert" if n == N_STAGES else f"apt_sub_scenario_{n}_steps_alert"
                events_log.append((event_type, id(cluster)))
                break

        if not added:
            new_cluster = {
                new_stage: {
                    "alert_id": getattr(new_alert, "alert_id", None),
                    "alert_type": new_alert.alert_type,
                    "timestamp": new_time,
                    "src_ip": new_alert.src_ip,
                    "src_port": new_alert.src_port,
                    "dst_ip": new_alert.dst_ip,
                    "dst_port": new_alert.dst_port,
                    "technique_id": new_alert.technique_id,
                    "technique_name": new_alert.technique_name,
                    "protocol": new_alert.protocol,
                    "infected_host": new_infected,
                    "stage": new_stage,
                }
            }
            clustered_dataset.append(new_cluster)
            clusters_by_host[new_infected].append(new_cluster)

    n_sub_events = sum(1 for e, _ in events_log if e != "apt_full_scenario_alert")
    n_full_events = sum(1 for e, _ in events_log if e == "apt_full_scenario_alert")
    print(f"AC completed: {len(clustered_dataset)} clusters formed "
          f"({n_sub_events} sub-scenario growth events, {n_full_events} full-scenario events).")

    flat_rows = []
    for cluster in clustered_dataset:
        row = {}
        for s in range(N_STAGES):
            row[f"S{s}"] = cluster.get(s)
        flat_rows.append(row)
    pd.DataFrame(flat_rows).to_csv(OUTPUT_CLUSTERED, index=False)

    return clustered_dataset

def cluster_filtering(clustered_dataset):
    filtered = []
    for cluster in clustered_dataset:
        n = len(cluster)
        if n >= 2:
            filtered.append(cluster)
        elif n == 1 and 0 in cluster:
            filtered.append(cluster)

    print(f"Cluster filtering completed: {len(filtered)} clusters retained "
          f"(>=2 stages, or a lone S0).")
    return filtered

def flatten_to_final_dataset(filtered_clustered_dataset):

    rows = []
    for cluster in filtered_clustered_dataset:
        stages_present = sorted(cluster.keys())

        for s in stages_present:
            rec = cluster[s]
            ts = rec["timestamp"]
            unix_ts = int(ts.timestamp()) if hasattr(ts, "timestamp") else ts

            rows.append({
                "alert_id": rec["alert_id"],
                "alert_type": rec["alert_type"],
                "timestamp": unix_ts,
                "src_ip": rec["src_ip"],
                "src_port": rec["src_port"],
                "dst_ip": rec["dst_ip"],
                "dst_port": rec["dst_port"],
                "infected_host": rec["infected_host"],
                "stage": f"S{s}",
            })

        if stages_present[-1] != FINAL_REAL_STAGE:
            rows.append({
                "alert_id": "",
                "alert_type": "nc_alert",
                "timestamp": "",
                "src_ip": "",
                "src_port": "",
                "dst_ip": "",
                "dst_port": "",
                "infected_host": "",
                "stage": NC_STEP_LABEL,
            })

    final_df = pd.DataFrame(rows, columns=[
        "alert_id", "alert_type", "timestamp", "src_ip", "src_port",
        "dest_ip", "dest_port", "infected_host", "stage",
    ])
    final_df.to_csv(OUTPUT_FINAL_DATASET)  # keep default index, matching old_apt.csv's leading index column

    n_complete = sum(1 for c in filtered_clustered_dataset if sorted(c.keys())[-1] == FINAL_REAL_STAGE)
    n_incomplete = len(filtered_clustered_dataset) - n_complete
    print(f"Final dataset flattened: {len(final_df)} rows "
          f"({n_complete} complete scenarios, {n_incomplete} incomplete -> nc_alert appended).")
    return final_df

def correlation_indexing(clustered_dataset):
    correlation_dataset = []
    for cluster in clustered_dataset:
        stages_present = sorted(cluster.keys())
        corr_id = 0
        for prev_s, cur_s in zip(stages_present[:-1], stages_present[1:]):
            prev_host = cluster[prev_s]["infected_host"]
            cur_host = cluster[cur_s]["infected_host"]
            if cur_host == prev_host:
                corr_id += 1

        n = len(stages_present)
        max_possible = n - 1
        record = {
            "n_stages": n,
            "stages_present": ";".join(f"S{s}" for s in stages_present),
            "infected_host": cluster[stages_present[0]]["infected_host"],
            "corr_id": corr_id,
            "max_possible_corr_id": max_possible,
            "fully_correlated": corr_id == max_possible,
            "alert_ids": ";".join(str(cluster[s]["alert_id"]) for s in stages_present),
            "start_time": cluster[stages_present[0]]["timestamp"],
            "end_time": cluster[stages_present[-1]]["timestamp"],
            "scenario_class": "full" if n == N_STAGES else f"sub_{n}",
        }
        correlation_dataset.append(record)

    df = pd.DataFrame(correlation_dataset)
    df.to_csv(OUTPUT_CORRELATION, index=False)
    print(f"CI completed: {len(correlation_dataset)} clusters indexed and scored.")
    return correlation_dataset

def evaluate_against_ground_truth(correlation_dataset, ground_truth_path):
    gt = pd.read_csv(ground_truth_path, dtype=str)

    gt_sets_by_class = defaultdict(set)
    all_gt_alert_ids = set()
    for _, row in gt.iterrows():
        ids = frozenset(row["alert_ids"].split(";")) if row["alert_ids"] else frozenset()
        scenario_class = "full" if row["scenario_type"] == "full" else f"sub_{row['num_stages']}"
        gt_sets_by_class[scenario_class].add(ids)
        all_gt_alert_ids |= set(ids)

    detected_sets_by_class = defaultdict(list)
    detected_alert_ids_in_multistage_clusters = set()
    for record in correlation_dataset:
        if record["n_stages"] < 2:
            continue
        ids = frozenset(record["alert_ids"].split(";"))
        detected_sets_by_class[record["scenario_class"]].append((ids, record))
        detected_alert_ids_in_multistage_clusters |= set(ids)

    results = []
    all_classes = sorted(set(gt_sets_by_class.keys()) | set(detected_sets_by_class.keys()))

    for scenario_class in all_classes:
        gt_sets = gt_sets_by_class.get(scenario_class, set())
        detected = detected_sets_by_class.get(scenario_class, [])
        detected_sets_only = [ids for ids, _ in detected]

        tp = sum(1 for s in gt_sets if s in detected_sets_only)
        fn = len(gt_sets) - tp
        fp = sum(1 for ids, rec in detected
                  if rec["fully_correlated"] and ids not in gt_sets)

        n_planted = len(gt_sets)
        tpr = tp / n_planted if n_planted > 0 else float("nan")

        results.append({
            "scenario_class": scenario_class,
            "n_planted": n_planted,
            "TP": tp,
            "FN": fn,
            "FP": fp,
            "TPR": round(tpr, 4) if n_planted > 0 else "",
        })

    alerts_full = pd.read_csv(INPUT_FILE, dtype=str)
    random_alert_ids = set(alerts_full.loc[alerts_full["is_apt"] == "0", "alert_id"])
    tn = len(random_alert_ids - detected_alert_ids_in_multistage_clusters)
    fp_alert_level = len(random_alert_ids & detected_alert_ids_in_multistage_clusters)

    results_df = pd.DataFrame(results)
    results_df.to_csv(OUTPUT_EVALUATION, index=False)

    print("\n--- Evaluation (per scenario class) ---")
    print(results_df.to_string(index=False))
    print(f"\nAlert-level: TN={tn} (random alerts correctly left uncorrelated), "
          f"random alerts caught in a multi-stage cluster={fp_alert_level}")

    return results_df

if __name__ == "__main__":
    start_all = time.time()

    t0 = time.time()
    alerts_to_AC = alert_filter(alerts_df)
    alerts_to_AC = alerts_to_AC.sort_values(by='timestamp', ascending=True)
    print(f"AF completed in {time.time() - t0:.3f}s")

    t0 = time.time()
    clustered = alert_clustering(alerts_to_AC)
    print(f"AC completed in {time.time() - t0:.3f}s")

    t0 = time.time()
    filtered_clustered = cluster_filtering(clustered)
    print(f"Cluster filtering completed in {time.time() - t0:.3f}s")

    t0 = time.time()
    flatten_to_final_dataset(filtered_clustered)
    print(f"Final dataset flattening completed in {time.time() - t0:.3f}s")

    t0 = time.time()
    correlation_dataset = correlation_indexing(filtered_clustered)
    print(f"CI completed in {time.time() - t0:.3f}s")

    t0 = time.time()
    if GROUND_TRUTH_FILE.exists():
        evaluate_against_ground_truth(correlation_dataset, GROUND_TRUTH_FILE)
        print(f"Evaluation completed in {time.time() - t0:.3f}s")
    else:
        print(f"Ground truth file not found at {GROUND_TRUTH_FILE}, skipping evaluation.")

    print(f"\nTotal runtime: {time.time() - start_all:.3f} seconds")