import pandas as pd
from datetime import datetime

INPUT_FILE = "apt.csv"
END_ALERTS = {"nc_alert", "tor_alert"}

def ts_to_datetime(ts):
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")

df = pd.read_csv(INPUT_FILE)
df["datetime"] = pd.to_datetime(df["timestamp"], unit="s")
print(f"Total alerts: {len(df)}")

scenarios = []
current_scenario = []

for _, row in df.iterrows():
    current_scenario.append(row)
    if row["alert_type"] in END_ALERTS:
        scenarios.append(pd.DataFrame(current_scenario))
        current_scenario = []

if current_scenario:
    scenarios.append(pd.DataFrame(current_scenario))

print(f"Total scenarios found: {len(scenarios)}")

scenario_starts = []
for scenario_id, scenario in enumerate(scenarios, start=1):
    first_row = scenario.iloc[0]
    scenario_starts.append({
        "scenario_id": scenario_id,
        "first_alert_id": first_row["alert_id"],
        "start_timestamp": first_row["timestamp"],
        "start_datetime": ts_to_datetime(first_row["timestamp"])
    })
scenario_starts_df = pd.DataFrame(scenario_starts)
print("\n" + "=" * 70)
print("CHECK 1: SCENARIO ORDER")
print("=" * 70)

scenario_order_violations = []

for i in range(1, len(scenario_starts_df)):
    prev_row = scenario_starts_df.iloc[i - 1]
    curr_row = scenario_starts_df.iloc[i]
    if curr_row["start_timestamp"] < prev_row["start_timestamp"]:
        scenario_order_violations.append({
            "previous_scenario": prev_row["scenario_id"],
            "previous_first_alert": prev_row["first_alert_id"],
            "previous_start": prev_row["start_datetime"],
            "current_scenario": curr_row["scenario_id"],
            "current_first_alert": curr_row["first_alert_id"],
            "current_start": curr_row["start_datetime"]
        })

if len(scenario_order_violations) == 0:
    print("All scenarios are chronologically ordered.")
else:
    print(f"Found {len(scenario_order_violations)} scenario ordering violations\n")
    violations_df = pd.DataFrame(scenario_order_violations)
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", None)
    print(violations_df)

print("\n" + "=" * 70)
print("CHECK 2: ALERT ORDER WITHIN EACH SCENARIO")
print("=" * 70)

alert_order_violations = []

for scenario_id, scenario in enumerate(scenarios, start=1):
    scenario = scenario.reset_index(drop=True)
    for i in range(1, len(scenario)):
        prev_row = scenario.iloc[i - 1]
        curr_row = scenario.iloc[i]
        if curr_row["timestamp"] < prev_row["timestamp"]:
            alert_order_violations.append({
                "scenario_id": scenario_id,
                "previous_alert_id": prev_row["alert_id"],
                "previous_alert_type": prev_row["alert_type"],
                "previous_time": ts_to_datetime(prev_row["timestamp"]),
                "current_alert_id": curr_row["alert_id"],
                "current_alert_type": curr_row["alert_type"],
                "current_time": ts_to_datetime(curr_row["timestamp"])
            })

if len(alert_order_violations) == 0:
    print("All alerts inside every scenario are chronologically ordered.")
else:
    print(f"Found {len(alert_order_violations)} alert ordering violations\n")

    violations_df = pd.DataFrame(alert_order_violations)
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", None)
    print(violations_df)

print("\n" + "=" * 70)
print("SUMMARY")
print("=" * 70)

print(f"Total Scenarios: {len(scenarios)}")
print(f"Scenario Order Violations: {len(scenario_order_violations)}")
print(f"Alert Order Violations: {len(alert_order_violations)}")