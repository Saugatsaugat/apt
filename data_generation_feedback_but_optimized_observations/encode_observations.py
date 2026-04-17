import pandas as pd
from config.constants import FilePaths

# Encoding
size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"

TRAINING_INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "train.csv"
TESTING_INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "test.csv"

OUTPUT_DIR = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}"
TRAINING_OUTPUT_DIR = OUTPUT_DIR / "encoded_train.csv"
TESTING_OUTPUT_DIR = OUTPUT_DIR / "encoded_test.csv"

alert_type_manual_mapping = {'disguised_exe_alert':0, 'file_hash_alert':1, 'email_attachment_alert':2,  # STAGE 0
                             'backdoor_alert':3, 'powershell_exe_alert':4,                              # STAGE 1
                             'log_tamper_alert':5, 'lolbins_alert':6, 'process_injection_alert':7,      # STAGE 2
                             'brute_force_alert':8, 'credential_dump_alert':9,                          # STAGE 3
                             'pass_hash_alert':10, 'wmi_alert':11,                                      # STAGE 4
                             'compressed_encrypted_data_alert':12, 'data_stage_alert':13,               # STAGE 5
                             'dns_tunnel_alert':14, 'tor_alert':15,                                     # STAGE 6
                             'binary_modify_alert': 16,                                                 # STAGE 7
                             'nc_alert':17,                                                             # STAGE 8
                             'persistence_loop_alert': 18}                                              # STAGE 9

# For Training
train_df = pd.read_csv(TRAINING_INPUT_FILE)
train_df['alert_type_encoded'] = train_df['alert_type'].map(alert_type_manual_mapping)
train_df.to_csv(TRAINING_OUTPUT_DIR, index=False)

# For Testing
test_df = pd.read_csv(TESTING_INPUT_FILE)
test_df['alert_type_encoded'] = test_df['alert_type'].map(alert_type_manual_mapping)
test_df.to_csv(TESTING_OUTPUT_DIR, index=False)