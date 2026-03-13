import glob
import csv
from collections import defaultdict
import time
import os
from config.constants import FilePaths


start_all = time.time()
print(f"Started at: {0}", start_all)

lifecycle_counts = defaultdict(int)

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

DATA_DIR = FilePaths.FOLDER_PATH / current_folder_name/ f"lifecycle_count_{size}"

pattern = os.path.join(DATA_DIR, "lifecycle_*_alerts.csv")
files = glob.glob(pattern)

for file in files:
    with open(file, "r") as f:
        reader = csv.reader(f, delimiter=",")
        next(reader, None)

        count = 0
        for row in reader:
            if not row:
                continue
            alert_type = row[0].strip()

            if alert_type in ["nc_alert", "persistence_loop_alert"]:
                if count > 0:
                    # print("Lifecycle ended with count:", count)
                    lifecycle_counts[count] += 1
                count = 0
            else:
                count += 1

OUTPUT_FILE = os.path.join(DATA_DIR, "lifecycle_summary.txt")
with open(OUTPUT_FILE, "w") as out:
    for length in sorted(lifecycle_counts):
        out.write(f"{length} -> {lifecycle_counts[length]}\n")

print("Lifecycle counts saved to lifecycle_summary.txt")

end_all = time.time()
print(f"Ended at: {0}", end_all)

print(f"\nTotal runtime: {end_all - start_all:.3f} seconds")