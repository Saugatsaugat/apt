import pandas as pd
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback"
TRAIN_DATASET_DIR = FilePaths.FOLDER_PATH / current_folder_name/ f"training_and_testing_10000000/lifecycle_2_alerts_train.csv"

df = pd.read_csv(TRAIN_DATASET_DIR)

result = df.groupby(['stage', 'alert_type']).size().reset_index(name='count')

for stage in sorted(df['stage'].unique()):
    stage_data = result[result['stage'] == stage]

    total = stage_data['count'].sum()
    print(f"\nStage {stage}: [total = {total}]")

    for _, row in stage_data.iterrows():
        print(f"{row['alert_type']} = {row['count']}")