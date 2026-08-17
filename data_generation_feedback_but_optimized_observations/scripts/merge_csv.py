from config.constants import FilePaths
import csv
import sys
import shutil
import pandas as pd

current_folder_name = "data_generation_feedback_but_optimized_observations"

INPUT_FILE1 =  "missing_elementary_alerts.csv"
INPUT_FILE2 =  "missing_elementary_alerts1.csv"
OUTPUT_FILE =  "dataset.csv"
chunk_size = 1_000_000

master_columns = ['alert_id', 'alert_type', 'timestamp', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'technique_id', 'technique_name', 'protocol', 'infected_host', 'stage']

with open(OUTPUT_FILE, "w", newline="") as f_out:
    for i, chunk in enumerate(pd.read_csv(INPUT_FILE1, chunksize=chunk_size)):
        chunk[master_columns].to_csv(f_out, index=False, header=(i == 0))

    for i, chunk in enumerate(pd.read_csv(INPUT_FILE2, chunksize=chunk_size)):
        chunk[master_columns].to_csv(f_out, index=False, header=False)

print("Merged done!")