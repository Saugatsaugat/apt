import pandas as pd
from sklearn.model_selection import train_test_split

# df = pd.read_csv("original_dataset.csv")
df = pd.read_csv("apt_scenarios.csv")

# df["First_Alert_Timestamp"] = pd.to_datetime(
#     df["First_Alert_Timestamp"]
# )

#0.7 because 0.8 did not gave sufficient dataset.
split_idx = int(len(df) * 0.5)

train_df = df.iloc[:split_idx].copy()
test_df = df.iloc[split_idx:].copy()

# train_df, test_df = train_test_split(
#     df,
#     test_size=0.5,
#     shuffle=True
# )

train_df = train_df.reset_index(drop=True)
test_df = test_df.reset_index(drop=True)

# train_df["count"] = 1
# test_df["count"] = 1

print(f"Unique rows in Train: {len(train_df)}")
print(f"Unique rows in Test : {len(test_df)}")

sequence_cols = [
    "Time_1",
    "Time_2",
    "Time_3",
    "Time_4",
    "Time_5",
    "count"
]

rename_map = {f'step_{i}': f'Time_{i}' for i in range(1, 6)}

train_df = train_df.rename(columns=rename_map)
test_df = test_df.rename(columns=rename_map)

train_df.to_csv(
    "train_old.csv",
    index=False
)

test_df.to_csv(
    "test_old.csv",
    index=False
)
print("done")