from config.constants import FilePaths

current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

size = FilePaths.FILE_SIZE
DATASET = FilePaths.FOLDER_PATH / current_folder_name / "lifecycle_count_10000000" / "lifecycle_7_alerts.csv"
# DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
# DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structured_{size}.csv"

with open(DATASET, "r", encoding="utf-8") as f:
    next(f)  # skip header
    row_count = sum(1 for _ in f)

print("Total Rows:", row_count)