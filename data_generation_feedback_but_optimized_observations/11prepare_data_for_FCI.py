import pandas as pd
from config.constants import FilePaths
import time

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_generated_{size}.csv"
OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"dataset_{size}.csv"

print("\nLoading dataset...")
alerts_df = pd.read_csv(INPUT_FILE, engine="pyarrow")
alerts_df.columns = alerts_df.columns.str.strip()

# alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"])
# alerts_df["timestamp"] = alerts_df["timestamp"].astype("int64") // 10**9

alerts_df["timestamp"] = (pd.to_datetime(alerts_df["timestamp"]).astype("int64") // 10**9)

alerts_df = alerts_df.sort_values(by="timestamp", kind="mergesort").reset_index(drop=True)
print(f"Loaded {len(alerts_df):,} alerts")

t0 = time.time()
alerts_to_AC = alerts_df.drop_duplicates(subset=["src_ip", "dst_ip", "alert_type", "timestamp"])
t1 = time.time()
print(f"\nAF completed in {t1 - t0:.2f} sec")

pd.DataFrame(alerts_to_AC).to_csv(OUTPUT,index=False)