import pandas as pd
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"

# INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"train.csv"
# OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"train_expanded.csv"

INPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"test.csv"
OUTPUT_FILE = FilePaths.FOLDER_PATH / current_folder_name / f"test_expanded.csv"

df = pd.read_csv(INPUT_FILE)

expanded_df = df.loc[df.index.repeat(df["count"])].reset_index(drop=True)

expanded_df = expanded_df.drop(columns=["count"])

expanded_df.to_csv(OUTPUT_FILE, index=False)

print(f"Original rows: {len(df)}")
print(f"Expanded rows: {len(expanded_df)}")
print(f"Saved to: {OUTPUT_FILE}")