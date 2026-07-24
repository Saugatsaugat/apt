import pandas as pd
import time
from datetime import datetime


start_all = time.time()
print(f"Started at: {datetime.now()}")

dataset = "test.csv"
OUTPUT_FILE = "test_apt.csv"

df = pd.read_csv(
    dataset,
    header=None,
    names=[
        "alert_id",
        "alert_type","timestamp",
        "src_ip","src_port",
        "dst_ip","dst_port",
        "infected_host","step"
    ]
)

df = df.iloc[1:].reset_index(drop=True)
df["step"] = pd.to_numeric(df["step"], errors="coerce")

output_rows = []
current_row = []

for row in df.itertuples(index=False):

    if pd.isna(row.alert_type):
        continue

    current_row.append(row.alert_type)

    if row.alert_type in ["nc_alert", "tor_alert"] or len(current_row) == 5:
        current_row += [""] * (5 - len(current_row))
        output_rows.append(current_row)
        current_row = []

columns = [f"Time_{i}" for i in range(1,6)]
result_df = pd.DataFrame(output_rows, columns=columns)

result_df.to_csv(OUTPUT_FILE, index=False)

print("APT scenario table saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")