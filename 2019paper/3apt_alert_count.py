import pandas as pd
import os
from config.constants import FilePaths
import time

start_all = time.time()

DATASET = "apt.csv"
df = pd.read_csv(DATASET)

grouped_cycles = {}
current_cycle = []
excluded_alert_types = ["nc_alert"]

for index, row in df.iterrows():
    current_cycle.append(row)
    if row["alert_type"] in excluded_alert_types:
        alert_count = len(current_cycle)-1

        current_cycle_df = pd.DataFrame(current_cycle)
        grouped_cycles.setdefault(alert_count, []).append(current_cycle_df)

        current_cycle = []

    elif row["step"] == "S5" or len(current_cycle) == 5:
        current_cycle_df = pd.DataFrame(current_cycle)
        grouped_cycles.setdefault(5, []).append(current_cycle_df)

        current_cycle = []

for alert_count, cycles in grouped_cycles.items():
    combined_df = pd.concat(cycles)
    filename = f"lifecycle_{alert_count}_alerts.csv"
    combined_df.to_csv(filename, index=False)
    print(f"Created: {filename}")

print("CompleteD!!!")
end_all = time.time()
print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")

