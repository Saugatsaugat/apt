import pandas as pd
import time
from config.constants import FilePaths
from datetime import datetime


start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

PROCESSED_FILTERED_CLUSTER = FilePaths.FOLDER_PATH / current_folder_name / f"processed_filtered_cluster_{size}.csv"
OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structured_{size}.csv"

df = pd.read_csv(
    PROCESSED_FILTERED_CLUSTER,
    header=None,
    names=[
        "alert_id",
        "alert_type","timestamp",
        "src_ip","src_port",
        "dst_ip","dst_port",
        "technique_id", "technique_name", "protocol",
        "infected_host","stage"
    ]
)

df = df.iloc[1:].reset_index(drop=True)
df["stage"] = pd.to_numeric(df["stage"], errors="coerce")

output_rows = []
current_row = []

for row in df.itertuples(index=False):

    if pd.isna(row.alert_type):
        continue

    current_row.append(row.alert_type)

    if row.alert_type in ["nc_alert", "dns_tunnel_alert", "tor_alert"] or len(current_row) == 7:
        # current_row = current_row[:8]
        current_row += [""] * (7 - len(current_row))
        output_rows.append(current_row)
        current_row = []

columns = [f"step_{i}" for i in range(1,8)]
result_df = pd.DataFrame(output_rows, columns=columns)

result_df.to_csv(OUTPUT_FILE, index=False)

print("APT scenario table saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")