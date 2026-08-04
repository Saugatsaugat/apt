import pandas as pd
import random

INPUT_FILE = "data/unique_scenarios_lists.csv"
SUMMARY_OUTPUT = "data/train_test_split_summary.csv"
TRAIN_OUTPUT = "data/train.csv"
TEST_OUTPUT = "data/test.csv"
RANDOM_SEED = 42
MAX_STEPS = 7
TRAIN_FRACTION = 0.5


def split_stage_sequence_groups(df, random_seed=RANDOM_SEED, train_fraction=TRAIN_FRACTION):
    rng = random.Random(random_seed)
    train_rows = []
    test_rows = []
    for stage_seq, group in df.groupby("stage_sequence"):
        idx = list(group.index)
        # rng.shuffle(idx)
        n = len(idx)
        if n == 1:
            # single-row groups go entirely to train (same behavior as before)
            n_train = 1
        else:
            n_train = round(n * train_fraction)
            n_train = min(max(n_train, 0), n)  # clamp just in case
        train_idx = idx[:n_train]
        test_idx = idx[n_train:]
        train_rows.append(df.loc[train_idx])
        test_rows.append(df.loc[test_idx])
    train_df = pd.concat(train_rows).sample(frac=1, random_state=random_seed).reset_index(drop=True)
    test_df = pd.concat(test_rows).sample(frac=1, random_state=random_seed).reset_index(drop=True)
    return train_df, test_df


def expand_observation_sequence(df, max_steps=MAX_STEPS):
    steps_split = df["observation_sequence"].str.split(" -> ", expand=True)
    steps_split.columns = [f"Time_{i+1}" for i in range(steps_split.shape[1])]
    for i in range(steps_split.shape[1], max_steps):
        steps_split[f"Time_{i+1}"] = None
    steps_split = steps_split[[f"Time_{i+1}" for i in range(max_steps)]]
    steps_split["count"] = df["count"].values
    return steps_split


def group_split_summary(df, train_df, test_df):
    total_counts = df.groupby("stage_sequence").size().rename("total_rows")
    train_counts = train_df.groupby("stage_sequence").size().rename("train_rows")
    test_counts = test_df.groupby("stage_sequence").size().rename("test_rows")
    summary = pd.concat([total_counts, train_counts, test_counts], axis=1).fillna(0)
    summary[["total_rows", "train_rows", "test_rows"]] = summary[["total_rows", "train_rows", "test_rows"]].astype(int)
    summary = summary.sort_values("total_rows", ascending=False).reset_index()
    return summary


if __name__ == "__main__":
    df = pd.read_csv(INPUT_FILE)
    train_df, test_df = split_stage_sequence_groups(df, train_fraction=TRAIN_FRACTION)
    print(f"Train fraction: {TRAIN_FRACTION}")
    print(f"Total rows: {len(df)}  ->  train: {len(train_df)}, test: {len(test_df)}")
    print(f"Stage sequence groups: {df['stage_sequence'].nunique()}")
    n_single_row_groups = (df.groupby('stage_sequence').size() == 1).sum()
    print(f"Groups with only 1 row (went entirely to train): {n_single_row_groups}")
    summary = group_split_summary(df, train_df, test_df)
    summary.to_csv(SUMMARY_OUTPUT, index=False)
    print(f"\nPer-stage-sequence split breakdown (full table written to {SUMMARY_OUTPUT}):")
    print(summary.to_string(index=False))
    train_final = expand_observation_sequence(train_df)
    test_final = expand_observation_sequence(test_df)
    train_final.to_csv(TRAIN_OUTPUT, index=False)
    test_final.to_csv(TEST_OUTPUT, index=False)
    print(f"\nTrain columns: {list(train_final.columns)}")
    print(f"Train sample:\n{train_final.head()}")
    print(f"\nWritten: {TRAIN_OUTPUT}")
    print(f"Written: {TEST_OUTPUT}")