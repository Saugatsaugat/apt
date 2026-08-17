import pandas as pd

INPUT_FILE = "dataset.csv"
OUTPUT_FILE = "final_dataset.csv"

alerts_to_remove = ["nc_alert", "persistence_loop_alert"]

chunk_size = 100_000
first_chunk = True

for chunk in pd.read_csv(INPUT_FILE, chunksize=chunk_size):
    filtered_chunk = chunk[~chunk["alert_type"].isin(alerts_to_remove)]

    filtered_chunk.to_csv(OUTPUT_FILE, index=False, mode="w" if first_chunk else "a", header=first_chunk)
    first_chunk = False

print("Done!")