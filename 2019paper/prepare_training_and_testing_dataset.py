import pandas as pd

df = pd.read_csv("unique_apt_scenarios_with_first_alert_timestamp_and_count.csv")

df["First_Alert_Timestamp"] = pd.to_datetime(
    df["First_Alert_Timestamp"]
)

df = df.sort_values(
    "First_Alert_Timestamp"
).reset_index(drop=True)

#0.7 because 0.8 did not gave sufficient dataset.
split_idx = int(len(df) * 0.5)

train_df = df.iloc[:split_idx].copy()
test_df = df.iloc[split_idx:].copy()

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

# def expand_by_count(data):
#     expanded = data.loc[
#         data.index.repeat(data["count"])
#     ].reset_index(drop=True)
#
#     return expanded[sequence_cols]
#
# train_expanded = expand_by_count(train_df)
# test_expanded = expand_by_count(test_df)
#
# train_expanded.to_csv(
#     "train.csv",
#     index=False
# )
#
# test_expanded.to_csv(
#     "test.csv",
#     index=False
# )

train_df.to_csv(
    "train.csv",
    index=False
)

test_df.to_csv(
    "test.csv",
    index=False
)
print("done")