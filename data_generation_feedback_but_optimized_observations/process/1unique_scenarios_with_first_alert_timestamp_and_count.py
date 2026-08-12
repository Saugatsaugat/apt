import pandas as pd
from config.constants import FilePaths

current_folder_name = "data_generation_feedback_but_optimized_observations"
size = FilePaths.FILE_SIZE

file_path = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"

INPUT_FILE = "data/ordered_apt_scenarios_based_on_first_alert_timestamp.csv"
OUTPUT_FILE = "data/original_dataset.csv"
df = pd.read_csv(INPUT_FILE)

scenario_cols = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5", "Time_6", "Time_7"]
df[scenario_cols] = df[scenario_cols].fillna("")

unique_scenarios = (
    df.groupby(scenario_cols, dropna=False)
      .agg(
          count=("timestamp_of_first_alert", "size"),
          First_Alert_Timestamp=("timestamp_of_first_alert", "min")
      )
      .reset_index()
)

unique_scenarios = unique_scenarios.sort_values(by="First_Alert_Timestamp", ascending=True)

unique_scenarios.to_csv(OUTPUT_FILE, index=False)

print(f"Total scenarios: {len(df)}")
print(f"Unique scenarios: {len(unique_scenarios)}")
print(f"Saved to {OUTPUT_FILE}")

print("\nTop unique scenarios:")
print(unique_scenarios.head(20))