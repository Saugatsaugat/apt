import pandas as pd
from collections import defaultdict
from collections import Counter

# Load dataset
df = pd.read_csv("apt_scenario_structured_3676.csv")
df = df.iloc[:500].copy()


# Alert -> Stage Mapping
alert_to_stage = {
    'disguised_exe_alert': "S1",'hash_alert': "S1", 'domain_alert': "S1",
    'ip_alert': "S2",'ssl_alert': "S2", 'domain_flux_alert':"S2",
    'brute_force_alert': "S3", 'pass_hash_alert': "S3",
    "scan_alert": "S4",
    'tor_alert': "S5",
    'nc_alert': "S6",
}

# Group scenarios by stage sequence
unique_scenarios = defaultdict(list)

for _, row in df.iterrows():

    alerts = [x for x in row.tolist() if pd.notna(x)]

    stages = [alert_to_stage[a] for a in alerts]

    stage_sequence = tuple(stages)

    unique_scenarios[stage_sequence].append(alerts)

output_rows = []

for idx, (stage_seq, obs_sequences) in enumerate(
        unique_scenarios.items(), start=1):

    scenario_id = f"unique_{idx}"

    # Count duplicate observation sequences
    obs_counter = Counter(tuple(obs) for obs in obs_sequences)

    for obs_seq, count in obs_counter.items():

        output_rows.append({
            "unique_scenario_id": scenario_id,
            "stage_sequence": " -> ".join(stage_seq),
            "observation_sequence": " -> ".join(obs_seq),
            "count": count
        })

result_df = pd.DataFrame(output_rows)

# Save
result_df.to_csv("unique_scenarios_lists.csv", index=False)

print(f"Saved {len(result_df)} rows to unique_scenarios_list.csv")