from config.constants import FilePaths
import pandas as pd

current_folder_name = "data_generation_feedback_but_optimized_observations"

DIR_FOLDER = FilePaths.FOLDER_PATH / current_folder_name / "apt_scenario_structure"
OUTPUT_DIR = DIR_FOLDER

csv_files = list(DIR_FOLDER.glob("*.csv"))

print(f"Found {len(csv_files)} files")

df = pd.concat((pd.read_csv(f) for f in csv_files), ignore_index=True)

output_file = OUTPUT_DIR / "merged_apt_scenario.csv"
df.to_csv(output_file, index=False)

print("Merged successfully!")