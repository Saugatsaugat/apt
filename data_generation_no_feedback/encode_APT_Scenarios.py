import pandas as pd
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

TRAIN_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_train.csv"
TEST_FILE = FilePaths.FOLDER_PATH/ current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_test.csv"

TRAIN_OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "encoded_train_of_APT.csv"
TEST_OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "encoded_test_of_APT.csv"

alert_type_manual_mapping = {'disguised_exe_alert':0, 'file_hash_alert':1, 'email_attachment_alert':2,  # STAGE 0
                             'backdoor_alert':3, 'powershell_exe_alert':4,                              # STAGE 1
                             'log_tamper_alert':5, 'lolbins_alert':6, 'process_injection_alert':7,      # STAGE 2
                             'brute_force_alert':8, 'credential_dump_alert':9,                          # STAGE 3
                             'pass_hash_alert':10, 'wmi_alert':11,                                      # STAGE 4
                             'compressed_encrypted_data_alert':12, 'data_stage_alert':13,               # STAGE 5
                             'dns_tunnel_alert':14, 'tor_alert':15, 'nc_alert':16}

def encode_dataset(input_file, output_file):
    df = pd.read_csv(input_file)

    step_columns = [col for col in df.columns if col.startswith("step_")]

    for col in step_columns:
        df[col] = df[col].map(alert_type_manual_mapping)

    df.to_csv(output_file, index=False)

encode_dataset(TRAIN_FILE, TRAIN_OUTPUT)
encode_dataset(TEST_FILE, TEST_OUTPUT)