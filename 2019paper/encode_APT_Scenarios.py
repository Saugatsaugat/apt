import pandas as pd

TRAIN_FILE = "train.csv"
TEST_FILE = "test.csv"

TRAIN_OUTPUT = "encoded_train_of_APT.csv"
TEST_OUTPUT = "encoded_test_of_APT.csv"

alert_type_manual_mapping = {'disguised_exe_alert': 1,'hash_alert': 2, 'domain_alert': 3,
                            'ip_alert': 4,'ssl_alert': 5, 'domain_flux_alert':6,
                            'brute_force_alert': 7, 'pass_hash_alert': 8,
                            "scan_alert": 9,
                            'tor_alert': 10,
                            'nc_alert': 11}

def encode_dataset(input_file, output_file):
    df = pd.read_csv(input_file)

    step_columns = [col for col in df.columns if col.startswith("Time_")]

    for col in step_columns:
        df[col] = df[col].map(alert_type_manual_mapping)

    df.to_csv(output_file, index=False)

encode_dataset(TRAIN_FILE, TRAIN_OUTPUT)
encode_dataset(TEST_FILE, TEST_OUTPUT)