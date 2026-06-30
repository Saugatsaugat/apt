import os
import glob
import pandas as pd
from sklearn.model_selection import train_test_split

OBS_MAP = {
    'disguised_exe_alert': 0, 'hash_alert': 1, 'domain_alert': 2,
    'ip_alert': 3, 'ssl_alert': 4, 'domain_flux_alert': 5,
    'brute_force_alert': 6, 'pass_hash_alert': 7, 'scan_alert': 8,
    'tor_alert': 9, 'nc_alert': 10,
}
STATE_MAP = {
    'disguised_exe_alert': 0, 'hash_alert': 0, 'domain_alert': 0,
    'ip_alert': 1, 'ssl_alert': 1, 'domain_flux_alert': 1,
    'brute_force_alert': 2, 'pass_hash_alert': 2, 'scan_alert': 3,
    'tor_alert': 4, 'nc_alert': 5,
}

STEP_COLS = ['step_1', 'step_2', 'step_3', 'step_4', 'step_5']

def apply_maps(df):
    for col in STEP_COLS:
        df[f'obs_{col}']   = df[col].map(OBS_MAP)
        df[f'state_{col}'] = df[col].map(STATE_MAP)
    return df

def process_file(path):
    raw = pd.read_csv(path)

    for col in STEP_COLS:
        if col not in raw.columns:
            raw[col] = None

    raw = raw[STEP_COLS]

    deduped = (
        raw.fillna('')
           .groupby(STEP_COLS, dropna=False)
           .size()
           .reset_index(name='count')
    )

    deduped[STEP_COLS] = deduped[STEP_COLS].replace('', None)
    deduped = apply_maps(deduped)

    return deduped

def build_train_test(folder='.', test_size=0.5, random_state=42):
    files = glob.glob(os.path.join(folder, 'apt_scenario_lifecycle_*_alerts.csv'))

    if not files:
        raise FileNotFoundError(f"No matching CSV files found in '{folder}'")

    all_train, all_test = [], []

    for path in sorted(files):
        name = os.path.basename(path)
        df = process_file(path)

        if len(df) < 2:
            print(f"  [WARN] {name}: only {len(df)} unique row(s) → all go to train")
            all_train.append(df)
            continue

        train, test = train_test_split(
            df, test_size=test_size, random_state=random_state
        )
        all_train.append(train)
        all_test.append(test)

        print(f"  {name}: {len(df)} unique rows → train {len(train)}, test {len(test)}")

    train_df = pd.concat(all_train, ignore_index=True)
    test_df  = pd.concat(all_test,  ignore_index=True)

    rename_map = {f'step_{i}': f'Time_{i}' for i in range(1, 6)}

    train_df = train_df.rename(columns=rename_map)
    test_df = test_df.rename(columns=rename_map)

    train_df.to_csv('train.csv', index=False)
    test_df.to_csv('test.csv', index=False)

    print(f"\nDone!  train.csv → {len(train_df)} rows | test.csv → {len(test_df)} rows")
    return train_df, test_df

if __name__ == '__main__':
    folder = '.'
    train_df, test_df = build_train_test(folder=folder)