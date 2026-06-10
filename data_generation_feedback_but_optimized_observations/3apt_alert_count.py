import pandas as pd
import os
from config.constants import FilePaths
import time

start_all = time.time()
current_folder_name = "data_generation_feedback_but_optimized_observations"

size = FilePaths.FILE_SIZE
DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
df = pd.read_csv(DATASET)

grouped_cycles = {}
current_cycle = []
excluded_alert_types = ["nc_alert", "persistence_loop_alert"]
# persistence_alerts = ["binary_modify_alert", "powershell_exe_alert", "backdoor_alert"]

for index, row in df.iterrows():
    current_cycle.append(row)
    if row["alert_type"] in excluded_alert_types:
        alert_count = len(current_cycle)-1

        current_cycle_df = pd.DataFrame(current_cycle)
        grouped_cycles.setdefault(alert_count, []).append(current_cycle_df)

        current_cycle = []
        continue
    elif row["stage"] == 7 and len(current_cycle) > 2:
        current_cycle_df = pd.DataFrame(current_cycle)
        grouped_cycles.setdefault(8, []).append(current_cycle_df)

        current_cycle = []
        continue

    if len(current_cycle) == 8:
        current_cycle_df = pd.DataFrame(current_cycle)
        grouped_cycles.setdefault(8, []).append(current_cycle_df)

        current_cycle = []
        continue

OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
os.makedirs(OUTPUT_DIR, exist_ok=True)

for alert_count, cycles in grouped_cycles.items():
    combined_df = pd.concat(cycles)
    filename = f"{OUTPUT_DIR}/lifecycle_{alert_count}_alerts.csv"
    combined_df.to_csv(filename, index=False)
    print(f"Created: {filename}")

print("Completed!!!")
end_all = time.time()
print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")

