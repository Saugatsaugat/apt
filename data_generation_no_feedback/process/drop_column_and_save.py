import pandas as pd

INPUT_FILE = "data/original_dataset.csv"
OUTPUT_FILE = "data/unique_sequences.csv"

df = pd.read_csv(INPUT_FILE)
df = df.drop(columns=["First_Alert_Timestamp"])
df.to_csv(OUTPUT_FILE, index=False)