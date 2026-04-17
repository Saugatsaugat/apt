from config.constants import FilePaths
from collections import deque
from pathlib import Path

current_folder_name = "data_generation_feedback_but_optimized_observations"
size = FilePaths.FILE_SIZE

DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / f"dataset_generated_{size}.csv"
OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / "Rows Strip"
OUTPUT_FILE = OUTPUT_DIR / "first_last_20_rows.csv"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

first_lines = []
with open(DATASET, "r") as f:
    for _ in range(11):
        first_lines.append(f.readline())

with open(DATASET, "r") as f:
    last_lines = list(deque(f, maxlen=10))

with open(OUTPUT_FILE, "w") as out:
    out.writelines(first_lines)
    out.write("\n")
    out.writelines(last_lines)

print(f"Saved to: {OUTPUT_FILE}")