import pandas as pd

input_file = "test_equal.csv"
output_file = "test_expanded.csv"

# input_file = "train_equal.csv"
# output_file = "train_expanded.csv"

df = pd.read_csv(input_file)

expanded_df = df.loc[df.index.repeat(df["count"])].reset_index(drop=True)

expanded_df = expanded_df.drop(columns=["count"])

expanded_df.to_csv(output_file, index=False)

print(f"Original rows: {len(df)}")
print(f"Expanded rows: {len(expanded_df)}")
print(f"Saved to: {output_file}")