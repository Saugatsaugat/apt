from pathlib import Path
import numpy as np
import pandas as pd

INPUT_CSV  = "unique_apt_scenarios_with_first_alert_timestamp_and_count.csv"
OUTPUT_DIR = Path(".")
RANDOM_SEED = 42

df = pd.read_csv(INPUT_CSV)
df = df.dropna(subset=["Time_1"]).reset_index(drop=True)
OBS_COLS = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]

df["seq_len"] = df[OBS_COLS].notna().sum(axis=1)

df["stratum"] = df["Time_1"] + "_len" + df["seq_len"].astype(str)

print(f"Total unique scenarios : {len(df)}")
print(f"Total instances (sum w): {int(df['Occurance'].sum())}")
print(f"\nStrata breakdown:")
print(df.groupby("stratum").agg(
    n_scenarios=("Occurance", "count"),
    total_instances=("Occurance", "sum")
).to_string())

rng = np.random.default_rng(RANDOM_SEED)

train_idx, test_idx = [], []

for stratum, group in df.groupby("stratum"):
    idx = group.index.tolist()
    rng.shuffle(idx)
    n_train = max(1, round(len(idx) * 0.8))
    train_idx.extend(idx[:n_train])
    test_idx.extend(idx[n_train:])

train_df = df.loc[train_idx].reset_index(drop=True)
test_df  = df.loc[test_idx].reset_index(drop=True)

KEEP_COLS = OBS_COLS + ["Occurance"]

train_out = train_df[KEEP_COLS].copy()
test_out  = test_df[KEEP_COLS].copy()

train_path = OUTPUT_DIR / "weighted_train.csv"
test_path  = OUTPUT_DIR / "weighted_test.csv"

train_out.to_csv(train_path, index=False)
test_out.to_csv(test_path,  index=False)

print(f"\n{'─'*50}")
print(f"Train : {len(train_out)} unique scenarios  |  {int(train_out['Occurance'].sum())} instances")
print(f"Test  : {len(test_out)}  unique scenarios  |  {int(test_out['Occurance'].sum())} instances")
print(f"\nSaved: {train_path}")
print(f"Saved: {test_path}")

train_keys = set(train_out[OBS_COLS].apply(tuple, axis=1))
test_keys  = set(test_out[OBS_COLS].apply(tuple, axis=1))
overlap    = train_keys & test_keys
print(f"\nOverlap between train/test keys: {len(overlap)}  (must be 0)")
assert len(overlap) == 0, "ERROR: overlap detected — check the split logic"
print("All checks passed.")