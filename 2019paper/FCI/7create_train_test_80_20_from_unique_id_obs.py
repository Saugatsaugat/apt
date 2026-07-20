import pandas as pd
import math
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"ordered_apt_scenarios_based_on_first_alert_timestamp_{size}.csv"
TRAIN_OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"train.csv"
TEST_OUTPUT = FilePaths.FOLDER_PATH / current_folder_name / f"test.csv"

TRAIN_FRACTION = 0.5
RANDOM_SEED = 42

STEP_COL_PREFIX = "Time_"
STEP_COLUMNS = None
COUNT_COL = "count"
GROUP_COL = None

df = pd.read_csv(INPUT_FILE)

step_cols = STEP_COLUMNS or [c for c in df.columns if c.startswith(STEP_COL_PREFIX)]

def join_steps(row):
    parts = [str(row[c]) for c in step_cols if pd.notna(row[c]) and str(row[c]).strip() != ""]
    return " -> ".join(parts)

df["observation_sequence"] = df.apply(join_steps, axis=1)

total_rows = len(df)
unique_sequences = df["observation_sequence"].nunique()
duplicate_rows = total_rows - unique_sequences

print(f"Total rows: {total_rows}")
print(f"Unique observation sequences: {unique_sequences}")
print(f"Duplicate rows (same sequence repeated): {duplicate_rows}")

if COUNT_COL and COUNT_COL in df.columns:
    grouped = (
        df.groupby("observation_sequence", as_index=False)[COUNT_COL]
        .sum()
        .rename(columns={COUNT_COL: "count"})
    )
else:
    grouped = (
        df.groupby("observation_sequence")
        .size()
        .reset_index(name="count")
    )

print(f"Rows after merging duplicates: {len(grouped)}")

max_steps = grouped["observation_sequence"].apply(lambda x: len(x.split(" -> "))).max()
step_out_cols = [f"{STEP_COL_PREFIX}{i+1}" for i in range(max_steps)]

def split_group(group: pd.DataFrame):
    singleton_rows = group[group["count"] == 1]
    splittable_rows = group[group["count"] != 1]

    shuffled = splittable_rows.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    n_total = len(shuffled)
    n_train = math.ceil(n_total * TRAIN_FRACTION)

    train_part = pd.concat([singleton_rows, shuffled.iloc[:n_train]])
    test_part = shuffled.iloc[n_train:]
    return train_part, test_part

train_parts = []
test_parts = []

if GROUP_COL and GROUP_COL in df.columns:
    group_lookup = df[["observation_sequence", GROUP_COL]].drop_duplicates("observation_sequence")
    grouped = grouped.merge(group_lookup, on="observation_sequence", how="left")
    for _, g in grouped.groupby(GROUP_COL):
        tr, te = split_group(g)
        train_parts.append(tr)
        test_parts.append(te)
else:
    tr, te = split_group(grouped)
    train_parts.append(tr)
    test_parts.append(te)

train_df = pd.concat(train_parts, ignore_index=True)
test_df = pd.concat(test_parts, ignore_index=True)


def expand_to_columns(data: pd.DataFrame) -> pd.DataFrame:
    steps_split = data["observation_sequence"].str.split(" -> ", expand=True)
    steps_split.columns = step_out_cols[:steps_split.shape[1]]
    for col in step_out_cols[steps_split.shape[1]:]:
        steps_split[col] = ""
    steps_split = steps_split.fillna("")
    out = pd.concat([steps_split.reset_index(drop=True), data["count"].reset_index(drop=True)], axis=1)
    return out.sort_values("count", ascending=False)


train_out = expand_to_columns(train_df)
test_out = expand_to_columns(test_df)

train_out.to_csv(TRAIN_OUTPUT, index=False)
test_out.to_csv(TEST_OUTPUT, index=False)

print(f"\nTrain rows: {len(train_out)} -> {TRAIN_OUTPUT}")
print(f"Test rows:  {len(test_out)} -> {TEST_OUTPUT}")