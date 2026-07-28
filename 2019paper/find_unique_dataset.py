import pandas as pd

INPUT_FILE = "apt_scenarios.csv"
df = pd.read_csv(INPUT_FILE)
time_cols = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]

result = (
    df.groupby(time_cols, dropna=False)
      .size()
      .reset_index(name="count")
)

result.to_csv("unique_sequences.csv", index=False)

print("Completed")