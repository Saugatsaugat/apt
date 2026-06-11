import pandas as pd
import glob
import os

from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"
target_folder_name = f"training_and_testing_{size}"
INPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / target_folder_name
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / target_folder_name

os.makedirs(OUTPUT_DIR, exist_ok=True)

file_pattern = os.path.join(INPUT_DIR, "apt_scenario_of_test.csv")
files = glob.glob(file_pattern)

print(f"Found {len(files)} files.")

for file in files:
    df = pd.read_csv(file)

    df["sequence"] = df.apply(
        lambda row: "|".join([str(x) for x in row if pd.notna(x) and str(x) != ""]),
        axis=1
    )

    grouped = df.groupby("sequence").size().reset_index(name="count")
    grouped["alert_size"] = grouped["sequence"].str.split("|").str.len()
    grouped = grouped.sort_values(by="alert_size", ascending=False)

    grouped["alert_size"] = grouped["sequence"].apply(lambda x: len(x.split("|")))

    grouped = grouped.sort_values(by=["alert_size", "count"], ascending=[False, False])

    output_file = os.path.join(OUTPUT_DIR, os.path.basename(file) + "_grouped.csv")
    grouped.to_csv(output_file, index=False)

    print(f"Processed: {file} -> {output_file}")