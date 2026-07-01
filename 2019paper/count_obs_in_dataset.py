import pandas as pd
from collections import defaultdict

df = pd.read_csv("train.csv")

time_cols = [f"Time_{i}" for i in range(1, 6)]

obs_counts = defaultdict(int)

for _, row in df.iterrows():
    weight = row["count"]
    for col in time_cols:
        obs = row[col]
        if pd.notna(obs):
            obs_counts[obs] += weight

obs_counts = pd.Series(obs_counts).sort_index()

for obs, count in obs_counts.items():
    print(f"{obs} -> {count}")

# obs_counts.rename("Count").to_csv("observation_counts.csv", header=True)