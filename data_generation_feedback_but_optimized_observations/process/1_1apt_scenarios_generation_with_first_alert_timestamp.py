import pandas as pd
from config.constants import FilePaths
from datetime import datetime

current_folder_name = "data_generation_feedback_but_optimized_observations"
size = FilePaths.FILE_SIZE

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / "ordered_apt_scenarios_based_on_first_alert_timestamp.csv"
END_ALERTS = {"nc_alert", "tor_alert", "dns_tunnel_alert","persistence_loop_alert"}

df = pd.read_csv(INPUT_FILE)

scenarios = []
current_alerts = []
first_timestamp = None

def ts_to_datetime(ts):
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")

for _, row in df.iterrows():
    if len(current_alerts) == 0:
        first_timestamp = pd.to_datetime(row["timestamp"], unit="s")
    current_alerts.append(row["alert_type"])

    if row["alert_type"] in END_ALERTS:
        scenario_row = {
            "timestamp_of_first_alert": first_timestamp
        }

        for i, alert in enumerate(current_alerts, start=1):
            scenario_row[f"Time_{i}"] = alert
        scenarios.append(scenario_row)
        current_alerts = []
        first_timestamp = None

max_len = max(
    len([c for c in row.keys() if c.startswith("Time_")])
    for row in scenarios
)

for row in scenarios:
    for i in range(1, max_len + 1):
        row.setdefault(f"Time_{i}", "")
cols = ["timestamp_of_first_alert"] + [
    f"Time_{i}" for i in range(1, max_len + 1)
]

apt_df = pd.DataFrame(scenarios)[cols]

#Order
apt_df = apt_df.sort_values("timestamp_of_first_alert")

#delete column because order is done
# apt_df = apt_df.drop(columns=["timestamp_of_first_alert"])

#Save file
apt_df.to_csv(OUTPUT_FILE, index=False)

print(f"Total scenarios: {len(apt_df)}")
print(f"Maximum scenario length: {max_len}")
print(f"Saved to: {OUTPUT_FILE}")

print("\nFirst 10 scenarios:")
print(apt_df.head(10))