import csv
import pandas as pd

INPUT_PATH = "ordered_apt_scenarios_based_on_first_alert_timestamp.csv"
TRAIN_PATH = "train_order.csv"
TEST_PATH = "test_order.csv"

TRAIN_RATIO = 0.5

TIME_COLS = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]
TIMESTAMP_COL = "timestamp_of_first_alert"

STATE_MAP = {
    'disguised_exe_alert': 'S1', 'hash_alert': 'S1', 'domain_alert': 'S1',
    'ip_alert': 'S2', 'ssl_alert': 'S2', 'domain_flux_alert': 'S2',
    'brute_force_alert': 'S3', 'pass_hash_alert': 'S3',
    'scan_alert': 'S4',
    'tor_alert': 'S5',
    'nc_alert': 'S6',
}


def observation_sequence(row):
    seq = []
    for c in TIME_COLS:
        val = row[c]
        if pd.notna(val) and str(val).strip() != "":
            seq.append(str(val).strip())
    return tuple(seq)


def stage_sequence(obs_seq):
    return tuple(STATE_MAP[o] for o in obs_seq)


def allocate_train_test(n, train_ratio):
    assignments = []
    acc = 0.0
    for _ in range(n):
        acc += train_ratio
        if acc >= 1.0:
            assignments.append(True)
            acc -= 1.0
        else:
            assignments.append(False)
    return assignments


def main():
    df = pd.read_csv(INPUT_PATH)
    df[TIMESTAMP_COL] = pd.to_datetime(df[TIMESTAMP_COL])
    df["obs_seq"] = df.apply(observation_sequence, axis=1)
    df["stage_seq"] = df["obs_seq"].apply(stage_sequence)

    n_total = len(df)
    n_unique_stage = df["stage_seq"].nunique()
    n_unique_obs = df["obs_seq"].nunique()
    print(f"Total rows: {n_total}")
    print(f"Unique stage sequences: {n_unique_stage}")
    print(f"Unique observation sequences: {n_unique_obs}")
    print(f"Target ratio (of PATTERNS, per stage group): {TRAIN_RATIO:.0%} train\n")

    train_idx = []
    test_idx = []

    for stage_seq_val, stage_group in df.groupby("stage_seq", sort=False):
        pattern_first_seen = (
            stage_group.sort_values(TIMESTAMP_COL, kind="mergesort")
            .drop_duplicates("obs_seq", keep="first")["obs_seq"]
            .tolist()
        )
        is_train_pattern = allocate_train_test(len(pattern_first_seen), TRAIN_RATIO)
        pattern_to_split = dict(zip(pattern_first_seen, is_train_pattern))

        stage_label = ",".join(stage_seq_val)
        print(f"{stage_label}: {len(pattern_first_seen)} unique patterns -> "
              f"{sum(is_train_pattern)} train pattern(s), "
              f"{len(is_train_pattern) - sum(is_train_pattern)} test pattern(s)")

        for obs_seq_val, goes_to_train in pattern_to_split.items():
            rows_for_pattern = stage_group[stage_group["obs_seq"] == obs_seq_val]
            if goes_to_train:
                train_idx.extend(rows_for_pattern.index.tolist())
            else:
                test_idx.extend(rows_for_pattern.index.tolist())

    train_df = (
        df.loc[train_idx]
        .sort_values(TIMESTAMP_COL, kind="mergesort")
        .drop(columns=["obs_seq", "stage_seq"])
        .reset_index(drop=True)
    )
    test_df = (
        df.loc[test_idx]
        .sort_values(TIMESTAMP_COL, kind="mergesort")
        .drop(columns=["obs_seq", "stage_seq"])
        .reset_index(drop=True)
    )

    print(f"\nTrain rows: {len(train_df)}  ({len(train_df)/n_total:.1%})")
    print(f"Test rows:  {len(test_df)}  ({len(test_df)/n_total:.1%})")

    train_stage = df.loc[train_idx, "stage_seq"]
    test_stage = df.loc[test_idx, "stage_seq"]
    print(f"Train unique stage sequences: {train_stage.nunique()} / {n_unique_stage}")
    print(f"Test unique stage sequences:  {test_stage.nunique()} / {n_unique_stage}")

    train_patterns = set(df.loc[train_idx, "obs_seq"])
    test_patterns = set(df.loc[test_idx, "obs_seq"])
    split_patterns = train_patterns & test_patterns
    assert not split_patterns, f"These patterns leaked across both sides: {split_patterns}"

    train_df.to_csv(TRAIN_PATH, index=False)
    test_df.to_csv(TEST_PATH, index=False)
    print(f"\nSaved: {TRAIN_PATH}, {TEST_PATH}")


if __name__ == "__main__":
    main()