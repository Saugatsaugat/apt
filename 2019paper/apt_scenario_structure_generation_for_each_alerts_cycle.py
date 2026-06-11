import pandas as pd
import time
from datetime import datetime
import os
import glob

start_all = time.time()
print(f"Started at: {datetime.now()}")

file_pattern = os.path.join("lifecycle_*_alerts.csv")
files = glob.glob(file_pattern)
print(f"Found {len(files)} files.")

for file in files:
    # if "lifecycle_1_alerts.csv" in file:
    #     continue

    print(f"Processing: {file}")
    df = pd.read_csv(file)

    # df = df.iloc[1:].reset_index(drop=True)
    df["step"] = pd.to_numeric(df["step"], errors="coerce")

    output_rows = []
    current_row = []

    for row in df.itertuples(index=False):

        if pd.isna(row.alert_type):
            continue

        current_row.append(row.alert_type)

        if row.alert_type in ["nc_alert","tor_alert"] or len(current_row) == 5:
            current_row += [""] * (5 - len(current_row))
            output_rows.append(current_row)
            current_row = []

    columns = [f"step_{i}" for i in range(1, 6)]
    result_df = pd.DataFrame(output_rows, columns=columns)

    base_name = os.path.basename(file).replace(".csv", "")
    result_df.to_csv(os.path.join("", f"apt_scenario_{base_name}.csv"), index=False)



print("APT scenario table saved")

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")