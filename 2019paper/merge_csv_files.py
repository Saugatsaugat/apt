import pandas as pd

# list of files
files = [
    "apt_scenario_lifecycle_1_alerts.csv",
    "apt_scenario_lifecycle_2_alerts.csv",
    "apt_scenario_lifecycle_3_alerts.csv",
    "apt_scenario_lifecycle_4_alerts.csv",
    "apt_scenario_lifecycle_5_alerts.csv"
]

# Read and combine all CSVs
df = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)

# Save merged file
df.to_csv("apt_scenario_structured_3676.csv", index=False)

print(f"Total rows : {len(df)}")