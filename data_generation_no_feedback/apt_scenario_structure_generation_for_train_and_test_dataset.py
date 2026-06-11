import pandas as pd
import time
from config.constants import FilePaths
from datetime import datetime


start_all = time.time()
print(f"Started at: {datetime.now()}")

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

TRAIN_DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" /"train.csv"
TEST_DATASET = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "test.csv"

TRAIN_OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_train.csv"
TEST_OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}"/ "apt_scenario_of_test.csv"


# region Train

train_df = pd.read_csv(
    TRAIN_DATASET,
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

train_df = train_df.iloc[1:].reset_index(drop=True)
train_df["stage"] = pd.to_numeric(train_df["stage"], errors="coerce")

output_rows = []
current_row = []

for row in train_df.itertuples(index=False):

    if pd.isna(row.alert_type):
        continue

    current_row.append(row.alert_type)

    if row.alert_type in ["nc_alert", "dns_tunnel_alert", "tor_alert"]:
        current_row += [""] * (7 - len(current_row))
        output_rows.append(current_row)
        current_row = []

columns = [f"step_{i}" for i in range(1,8)]
result_df = pd.DataFrame(output_rows, columns=columns)

result_df.to_csv(TRAIN_OUTPUT_FILE, index=False)

print("APT scenario table fo train data saved")
# endregion

######################

# region Test

test_df = pd.read_csv(
    TEST_DATASET,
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

test_df = test_df.iloc[1:].reset_index(drop=True)
test_df["stage"] = pd.to_numeric(test_df["stage"], errors="coerce")

output_rows = []
current_row = []

for row in test_df.itertuples(index=False):

    if pd.isna(row.alert_type):
        continue

    current_row.append(row.alert_type)

    if row.alert_type in ["nc_alert", "dns_tunnel_alert", "tor_alert"]:
        current_row += [""] * (7 - len(current_row))
        output_rows.append(current_row)
        current_row = []

columns = [f"step_{i}" for i in range(1,8)]
result_df1 = pd.DataFrame(output_rows, columns=columns)

result_df1.to_csv(TEST_OUTPUT_FILE, index=False)

print("APT scenario table for test data saved")
# endregion

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")