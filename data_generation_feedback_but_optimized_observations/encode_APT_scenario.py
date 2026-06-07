import pandas as pd
import time
from config.constants import FilePaths
from datetime import datetime
import os
import glob

start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structure_encoded"

os.makedirs(OUTPUT_DIR, exist_ok=True)

state_map = {
    "disguised_exe_alert": 0, "file_hash_alert": 0, "email_attachment_alert": 0,
    "backdoor_alert": 1, "powershell_exe_alert": 1,
    "log_tamper_alert": 2, "lolbins_alert": 2, "process_injection_alert": 2,
    "brute_force_alert": 3, "credential_dump_alert": 3,
    "pass_hash_alert": 4, "wmi_alert": 4,
    "compressed_encrypted_data_alert": 5, "data_stage_alert": 5,
    "dns_tunnel_alert": 6, "tor_alert": 6,
    "binary_modify_alert": 7,
    "nc_alert": 8,
    "persistence_loop_alert": 9
}

state_map = {k.lower(): v for k, v in state_map.items()}

def clean(x):
    if pd.isna(x):
        return ""
    return str(x).strip().replace('"', '').replace("'", "").lower()

file_pattern = os.path.join(INPUT_DIR, "lifecycle_*_alerts.csv")
files = glob.glob(file_pattern)
print(f"Found {len(files)} files.")

for file in files:
    if "lifecycle_1_alerts.csv" in file:
        continue

    print(f"Processing: {file}")
    df = pd.read_csv(file)
    df["stage"] = pd.to_numeric(df["stage"], errors="coerce")
    output_rows = []
    current_row = []

    for row in df.itertuples(index=False):
        alert = clean(row.alert_type)
        if alert == "":
            continue

        current_row.append(state_map[alert])
        if row.stage in [8, 9] or len(current_row) == 8:
            current_row += [""] * (8 - len(current_row))
            output_rows.append(current_row)
            current_row = []

    columns = [f"step_{i}" for i in range(1, 9)]
    result_df = pd.DataFrame(output_rows, columns=columns)

    base_name = os.path.basename(file).replace(".csv", "")
    result_df.to_csv(os.path.join(OUTPUT_DIR, f"encoded_apt_scenario_{base_name}.csv"), index=False)

print("APT scenario table (encoded) saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")