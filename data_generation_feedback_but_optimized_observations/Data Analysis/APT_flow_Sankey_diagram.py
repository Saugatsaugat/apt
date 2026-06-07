from config.constants import FilePaths
import pandas as pd
from collections import Counter
import plotly.graph_objects as go

current_folder_name = "data_generation_feedback_but_optimized_observations"

size = FilePaths.FILE_SIZE
DATASET = FilePaths.FOLDER_PATH / current_folder_name / "apt_scenario_structure" / "merged_apt_scenario.csv"
df = pd.read_csv(DATASET)

links = Counter()
for i in range(1, 8):
    for _, row in df.iterrows():
        src = row[f"step_{i}"]
        tgt = row[f"step_{i + 1}"]

        if pd.isna(src) or pd.isna(tgt):
            continue

        links[(src, tgt)] += 1

nodes = list(set([x for pair in links for x in pair]))
node_index = {node: i for i, node in enumerate(nodes)}

source = [node_index[k[0]] for k in links]
target = [node_index[k[1]] for k in links]
value = list(links.values())

fig = go.Figure(data=[go.Sankey(
    node=dict(label=nodes),
    link=dict(source=source, target=target, value=value)
)])

fig.show()