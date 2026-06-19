import pandas as pd

INPUT_FILE = "ordered_apt_scenarios_based_on_first_alert_timestamp.csv"
OUTPUT_FILE = "unique_apt_scenarios_with_first_alert_timestamp_and_count.csv"
df = pd.read_csv(INPUT_FILE)

scenario_cols = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]
df[scenario_cols] = df[scenario_cols].fillna("")

unique_scenarios = (
    df.groupby(scenario_cols, dropna=False)
      .agg(
          count=("timestamp_of_first_alert", "size"),
          first_seen=("timestamp_of_first_alert", "min")
      )
      .reset_index()
)

unique_scenarios = unique_scenarios.sort_values(
    by="count",
    ascending=False
)

unique_scenarios.to_csv(OUTPUT_FILE, index=False)

print(f"Total scenarios: {len(df)}")
print(f"Unique scenarios: {len(unique_scenarios)}")
print(f"Saved to {OUTPUT_FILE}")

print("\nTop unique scenarios:")
print(unique_scenarios.head(20))