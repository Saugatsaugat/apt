import pandas as pd
import numpy as np
from config.constants import FilePaths
import time

size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"
INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"
OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_{size}.csv"

print("\nLoading dataset...")
alerts_df = pd.read_csv(INPUT_FILE, engine="pyarrow")
alerts_df.columns = alerts_df.columns.str.strip()
print("Columns:", alerts_df.columns.tolist())

alerts_df = alerts_df.sort_values(by="timestamp", kind="mergesort").reset_index(drop=True)
print(f"Loaded {len(alerts_df):,} alerts")

t0 = time.time()

alerts_to_AC = alerts_df.drop_duplicates(subset=["src_ip", "dst_ip", "alert_type", "timestamp"])
alerts_to_AC = alerts_to_AC[alerts_to_AC["alert_type"] != "nc_alert"].copy()

drop_cols = [c for c in alerts_to_AC.columns if c == "alert_id" or c.startswith("Unnamed")]
alerts_to_AC = alerts_to_AC.drop(columns=drop_cols)

df = alerts_to_AC.reset_index(drop=True)
df["alert_id"] = np.arange(1, len(df) + 1, dtype="int64")
df = df[["alert_id"] + [c for c in df.columns if c != "alert_id"]]

t1 = time.time()
print(f"\nAF completed in {t1 - t0:.2f} sec")
print("Final columns:", df.columns.tolist())   # confirm no Unnamed: * remains
print(df.head())

df.to_csv(OUTPUT, index=False)