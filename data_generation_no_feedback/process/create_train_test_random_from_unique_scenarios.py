import pandas as pd
from sklearn.model_selection import train_test_split
from datetime import datetime

INPUT_APT_SCENARIOS_FILE = "data/unique_sequences.csv"
TRAIN_OUTPUT_FILE = "data/train_expanded.csv"
TEST_OUTPUT_FILE = "data/test_expanded.csv"
TEST_SIZE = 0.2

def create_test_train():
    df = pd.read_csv(INPUT_APT_SCENARIOS_FILE)
    train_df, test_df = train_test_split(df, test_size=TEST_SIZE, shuffle=True )

    train_df = train_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    rename_map = {f'step_{i}': f'Time_{i}' for i in range(1, 8)}

    train_df = train_df.rename(columns=rename_map)
    test_df = test_df.rename(columns=rename_map)

    expanded_train_df = train_df.loc[train_df.index.repeat(train_df["count"])].reset_index(drop=True)
    expanded_train_df = expanded_train_df.drop(columns=["count"])
    expanded_train_df.to_csv(TRAIN_OUTPUT_FILE, index=False)

    expanded_test_df = test_df.loc[test_df.index.repeat(test_df["count"])].reset_index(drop=True)
    expanded_test_df = expanded_test_df.drop(columns=["count"])
    expanded_test_df.to_csv(TEST_OUTPUT_FILE, index=False)

if __name__ == "__main__":
    print(f"Started at: {datetime.now()}")
    create_test_train()
    print(f"Completed at: {datetime.now()}")