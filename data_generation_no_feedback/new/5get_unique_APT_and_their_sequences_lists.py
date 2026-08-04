import pandas as pd
from collections import defaultdict
from collections import Counter
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/new/data/"
INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name/ f"apt_scenario_structured.csv"

# Load dataset
df = pd.read_csv(INPUT_FILE)

# Alert -> Stage Mapping
alert_to_stage = {
    'disguised_exe_alert': "S0", 'file_hash_alert': "S0", 'email_attachment_alert': "S0",
    'backdoor_alert': "S1", 'powershell_exe_alert': "S1",
    'log_tamper_alert': "S2", 'lolbins_alert': "S2", 'process_injection_alert': "S2",
    'brute_force_alert': "S3", 'credential_dump_alert': "S3",
    'pass_hash_alert': "S4", 'wmi_alert': "S4",
    'compressed_encrypted_data_alert': "S5", 'data_stage_alert': "S5",
    'dns_tunnel_alert': "S6", 'tor_alert': "S6",
    'nc_alert': "S7"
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
result_df.to_csv("data/unique_scenarios_lists.csv", index=False)

print(f"Saved {len(result_df)} rows to unique_scenarios_list.csv")