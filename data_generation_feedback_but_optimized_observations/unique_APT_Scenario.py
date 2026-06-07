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

INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / "apt_scenario_structure_encoded"

file_pattern = os.path.join(INPUT_DIR, "*.csv")
files = glob.glob(file_pattern)

print(f"Found {len(files)} files\n")
counter = 1
for file in files:
    print(f"Processing: {file}")

    df = pd.read_csv(file)


    df_tuples = df.apply(lambda row: tuple(row), axis=1)

    counts = df_tuples.value_counts()

    print(f"\nUnique sequences: {len(counts)}\n")

    for seq, count in counts.items():
        print(f"{counter}: {seq} → {count}")
        counter = counter + 1

    print("\n" + "="*20 + "\n")