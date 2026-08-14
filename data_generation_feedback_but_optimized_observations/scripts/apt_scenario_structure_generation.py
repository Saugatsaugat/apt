import pandas as pd
import time
from datetime import datetime


start_all = time.time()
print(f"Started at: {datetime.now()}")

PROCESSED_FILTERED_CLUSTER = "processed_filtered_cluster.csv"
OUTPUT_FILE = "apt.csv"

df = pd.read_csv(PROCESSED_FILTERED_CLUSTER)

# df = df.iloc[1:].reset_index(drop=True)
df["stage"] = pd.to_numeric(df["stage"], errors="coerce")

output_rows = []
current_row = []

for row in df.itertuples(index=False):

    if pd.isna(row.alert_type):
        continue

    current_row.append(row.alert_type)

    if row.stage in [8,9] or len(current_row) == 8:
        # current_row = current_row[:8]
        current_row += [""] * (8 - len(current_row))
        output_rows.append(current_row)
        current_row = []

columns = [f"step_{i}" for i in range(1,9)]
result_df = pd.DataFrame(output_rows, columns=columns)

result_df.to_csv(OUTPUT_FILE, index=False)

print("APT scenario table saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")