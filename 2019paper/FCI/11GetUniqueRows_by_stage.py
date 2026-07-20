import pandas as pd
from config.constants import FilePaths
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"

DATA_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"test_expanded.csv"
OUTPUT_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"unique_rows_by_stage.csv"

# Convert to Stage
alert_steps = {
    'disguised_exe_alert': "S0",'hash_alert': "S0", 'domain_alert': "S0",
                            'ip_alert': "S1",'ssl_alert': "S1", 'domain_flux_alert': "S1",
                            'brute_force_alert': "S2", 'pass_hash_alert': "S2",
                            "scan_alert": "S3",
                            'tor_alert': "S4",
                            'nc_alert': "S5"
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