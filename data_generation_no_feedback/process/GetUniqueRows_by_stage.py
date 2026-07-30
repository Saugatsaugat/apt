import pandas as pd
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")

DATA_PATH = "data/test.csv"
# DATA_PATH = "data/train.csv"
OUTPUT_PATH = "data/unique_stages.csv"

# Convert to Stage
alert_steps = {
    "disguised_exe_alert": "S0", "file_hash_alert": "S0", "email_attachment_alert": "S0",
    "backdoor_alert": "S1", "powershell_exe_alert": "S1",
    "log_tamper_alert": "S2", "lolbins_alert": "S2", "process_injection_alert": "S2",
    "brute_force_alert": "S3", "credential_dump_alert": "S3",
    "pass_hash_alert": "S4", "wmi_alert": "S4",
    "compressed_encrypted_data_alert": "S5", "data_stage_alert": "S5",
    "dns_tunnel_alert": "S6", "tor_alert": "S6",
    "nc_alert": "S8"
}
df = pd.read_csv(DATA_PATH)

encoded_df = df.applymap(lambda x: alert_steps.get(x, "") if pd.notna(x) else "")

cols_to_compare = encoded_df.columns.tolist()
if 'index' in cols_to_compare:
    cols_to_compare.remove('index')

unique = encoded_df.drop_duplicates(subset=cols_to_compare)
unique.to_csv(OUTPUT_PATH, index=False)

print("Total unique rows: ", len(unique))

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")