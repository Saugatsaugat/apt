import os
import glob
import pandas as pd
from sklearn.model_selection import train_test_split
from config.constants import FilePaths
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")
size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback"
INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"lifecycle_count_{size}"
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}"

TEST_SIZE = 0.2
RANDOM_STATE = 42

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

    df = pd.read_csv(file)

    train_df, test_df = train_test_split(
        df,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        shuffle=True
    )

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