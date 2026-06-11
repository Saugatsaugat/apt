import pandas as pd
import time
from config.constants import FilePaths
from datetime import datetime
import os
import glob

start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structure"

os.makedirs(OUTPUT_DIR, exist_ok=True)

file_pattern = os.path.join(INPUT_DIR, "lifecycle_*_alerts.csv")
files = glob.glob(file_pattern)
print(f"Found {len(files)} files.")

for file in files:
    # if "lifecycle_1_alerts.csv" in file:
    #     continue

    print(f"Processing: {file}")
    df = pd.read_csv(file)

    # df = df.iloc[1:].reset_index(drop=True)
    df["stage"] = pd.to_numeric(df["stage"], errors="coerce")

    output_rows = []
    current_row = []

    for row in df.itertuples(index=False):

        if pd.isna(row.alert_type):
            continue

        current_row.append(row.alert_type)

        if row.alert_type in ["nc_alert", "dns_tunnel_alert", "tor_alert"] or len(current_row) == 7:
            current_row += [""] * (7 - len(current_row))
            output_rows.append(current_row)
            current_row = []

    columns = [f"step_{i}" for i in range(1, 8)]
    result_df = pd.DataFrame(output_rows, columns=columns)

    base_name = os.path.basename(file).replace(".csv", "")
    result_df.to_csv(os.path.join(OUTPUT_DIR, f"apt_scenario_{base_name}.csv"), index=False)



print("APT scenario table saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")