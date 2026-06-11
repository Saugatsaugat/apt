import pandas as pd
from config.constants import FilePaths
from datetime import datetime
import time

start_all = time.time()
print(f"Started at: {datetime.now()}")
size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"
# DATA_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"apt_scenario_structured_{size}.csv"
# OUTPUT_PATH = FilePaths.FOLDER_PATH / current_folder_name / f"unique_rows_by_observations.csv"

DATA_PATH = FilePaths.FOLDER_PATH / current_folder_name / "training_and_testing_10000000" / f"apt_scenario_of_test.csv"
OUTPUT_PATH = FilePaths.FOLDER_PATH / current_folder_name / "training_and_testing_10000000" /f"unique_rows_by_observations_test.csv"
df = pd.read_csv(DATA_PATH)

cols_to_compare = df.columns.tolist()
if 'index' in cols_to_compare:
    cols_to_compare.remove('index')

unique = df.drop_duplicates(subset=cols_to_compare)
unique.to_csv(OUTPUT_PATH, index=False)

print("Total unique rows: ", len(unique))

end_all = time.time()
print(f"Completed at: {datetime.now()}")
print(f"Total runtime: {end_all - start_all:.3f} seconds")