import time

import pandas as pd
import os
from config.constants import FilePaths
import time

start_all = time.time()

size = FilePaths.FILE_SIZE
DATASET = FilePaths.FOLDER_PATH / f"ordered_timestamp_FCI_dataset_final_{size}.csv"

# Load dataset
df = pd.read_csv(DATASET)  # change filename

# Make sure alert_type column exists
if "alert_type" not in df.columns:
    raise Exception("alert_type column not found!")

lifecycles = []
current_cycle = []

for index, row in df.iterrows():
    current_cycle.append(row)

    #nc_alert found? or stage is 7 then lifecycle ends
    if row["alert_type"] == "nc_alert" or row["stage"] == 7:
        lifecycles.append(pd.DataFrame(current_cycle))
        current_cycle = []

# Dictionary to group by alert count
grouped_cycles = {}

for cycle in lifecycles:
    # Count alerts excluding nc_alert
    alert_count = len(cycle[cycle["alert_type"] != "nc_alert"])

    if alert_count not in grouped_cycles:
        grouped_cycles[alert_count] = []

    grouped_cycles[alert_count].append(cycle)

# Create output directory
OUTPUT_DIR = FilePaths.FOLDER_PATH / f"lifecycle_count_{size}"

os.makedirs(OUTPUT_DIR, exist_ok=True)

# Export CSV files
for alert_count, cycles in grouped_cycles.items():
    combined_df = pd.concat(cycles)
    filename = f"{OUTPUT_DIR}/lifecycle_{alert_count}_alerts.csv"
    combined_df.to_csv(filename, index=False)
    print(f"Created: {filename}")

print("CompleteD!!!")
end_all = time.time()
print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")