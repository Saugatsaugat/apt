import math
import os
import glob
import pandas as pd
import re
from config.constants import FilePaths
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")
size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"
INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}"

# TEST_SIZE = 0.2
# RANDOM_STATE = 42

os.makedirs(OUTPUT_DIR, exist_ok=True)

file_pattern = os.path.join(INPUT_DIR, "lifecycle_*_alerts.csv")
files = glob.glob(file_pattern)

print(f"Found {len(files)} files.")

all_train_dfs = []
all_test_dfs = []

for file in files:
    if "lifecycle_1_alerts.csv" in file:
        continue

    print(f"Processing: {file}")


    index = re.search(r'lifecycle_(\d+)_alerts\.csv', file)
    index = int(index.group(1)) if index else None

    df = pd.read_csv(file)
    split_index = (0.8 * len(df))

    floor_val = math.floor(split_index)
    if index != 7:
        while df.iloc[floor_val-1]["alert_type"] != "nc_alert":
            floor_val += 1
        split_index = floor_val
    else:
        while df.iloc[floor_val-1]["alert_type"] not in ["dns_tunnel_alert", "tor_alert"]:
            floor_val += 1
        split_index = floor_val


    train_df = df.iloc[:int(split_index)]
    test_df = df.iloc[int(split_index):]

    base_name = os.path.basename(file).replace(".csv", "")

    train_file = os.path.join(OUTPUT_DIR, f"{base_name}_train.csv")
    test_file = os.path.join(OUTPUT_DIR, f"{base_name}_test.csv")

    train_df.to_csv(train_file, index=False)
    test_df.to_csv(test_file, index=False)

    all_train_dfs.append(train_df)
    all_test_dfs.append(test_df)

if all_train_dfs:
    combined_train = pd.concat(all_train_dfs, ignore_index=True)
    combined_train.to_csv(os.path.join(OUTPUT_DIR, "train.csv"), index=False)

if all_test_dfs:
    combined_test = pd.concat(all_test_dfs, ignore_index=True)
    combined_test.to_csv(os.path.join(OUTPUT_DIR, "test.csv"), index=False)

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")