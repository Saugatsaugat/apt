from sklearn.model_selection import train_test_split
import pandas as pd

dataset = pd.read_csv("unique_sequences.csv")
train_df, test_df = train_test_split(
    dataset,
    test_size=0.5,
    # random_state=42,
    # shuffle=True
)
pd.DataFrame(train_df).to_csv("train.csv", index = False)
pd.DataFrame(test_df).to_csv("test.csv", index = False)