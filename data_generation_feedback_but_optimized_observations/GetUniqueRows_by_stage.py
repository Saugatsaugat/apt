import pandas as pd
from config.constants import FilePaths
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

DATA_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structured_{size}.csv"
OUTPUT_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"unique_rows_by_stage.csv"

# Convert to Stage
alert_steps = {
    "disguised_exe_alert": "S0", "file_hash_alert": "S0", "domain_alert": "S0", "email_attachment_alert": "S0",
    "unauth_file_registry_alert": "S1", "dll_hijack_alert": "S1", "backdoor_alert": "S1", "powershell_exe_alert": "S1",
    "log_tamper_alert": "S2", "obfuscated_call_alert": "S2", "lolbins_alert": "S2", "process_injection_alert": "S2",
    "brute_force_alert": "S3", "credential_dump_alert": "S3",
    "pass_hash_alert": "S4", "wmi_alert": "S4", "rdp_alert": "S4",
    "large_file_access_alert": "S5", "compressed_encrypted_data_alert": "S5", "data_stage_alert": "S5",
    "smtp_alert": "S6", "dns_tunnel_alert": "S6", "tor_alert": "S6",
    "binary_modify_alert": "S7",
    "nc_alert": "S8",
    "persistence_loop_alert": "S9"
}
df = pd.read_csv(DATA_PATH)

# Replace alerts with encoded stages
encoded_df = df.applymap(lambda x: alert_steps.get(x, "") if pd.notna(x) else "")

# # Save encoded dataset
# encoded_df.to_csv(OUTPUT_PATH, index=False)
#
# print("Encoded dataset saved")


cols_to_compare = encoded_df.columns.tolist()
if 'index' in cols_to_compare:
    cols_to_compare.remove('index')

unique = encoded_df.drop_duplicates(subset=cols_to_compare)
unique.to_csv(OUTPUT_PATH, index=False)

print("Total unique rows: ", len(unique))

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")