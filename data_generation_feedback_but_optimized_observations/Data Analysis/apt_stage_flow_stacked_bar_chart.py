import seaborn as sns
import matplotlib.pyplot as plt
import pandas as pd
from config.constants import FilePaths

current_folder_name = "data_generation_feedback_but_optimized_observations"

size = FilePaths.FILE_SIZE
DATASET = FilePaths.FOLDER_PATH / current_folder_name / "apt_scenario_structure" / "merged_apt_scenario.csv"
df = pd.read_csv(DATASET)

freq = pd.DataFrame({
    col: df[col].value_counts() for col in df.columns
}).fillna(0)

freq.T.plot(kind='bar', stacked=True, figsize=(10,8))
plt.title("Distribution of Alerts per Step")
plt.xlabel("Steps")
plt.ylabel("Count")
plt.legend(bbox_to_anchor=(1.05,1))
plt.show()