import csv
import random
from collections import defaultdict, OrderedDict
from math import floor

INPUT_CSV = "data/unique_scenarios_lists.csv"
TRAIN_SIZE = 0.8
TRAIN_OUT = "data/train.csv"
TEST_OUT = "data/test.csv"
SEED = 42

random.seed(SEED)

with open(INPUT_CSV, newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

max_steps = max(len(r["observation_sequence"].split("->")) for r in rows)

groups = defaultdict(list)
for r in rows:
    groups[r["unique_scenario_id"]].append(r)

train_rows, test_rows = [], []

for scenario_id, scenario_rows in groups.items():
    scenario_rows = scenario_rows[:]
    random.shuffle(scenario_rows)

    n_train = floor(len(scenario_rows) * TRAIN_SIZE)
    train_rows.extend(scenario_rows[:n_train])
    test_rows.extend(scenario_rows[n_train:])

    print(f"{scenario_id}: {len(scenario_rows)} sequences -> "
          f"{n_train} train / {len(scenario_rows) - n_train} test")

def expand(row):
    steps = [s.strip() for s in row["observation_sequence"].split("->")]
    out = OrderedDict()
    for i in range(1, max_steps + 1):
        out[f"Time_{i}"] = steps[i - 1] if i <= len(steps) else ""
    out["count"] = row["count"]
    return out

fieldnames = [f"Time_{i}" for i in range(1, max_steps + 1)] + ["count"]

for out_path, data in [(TRAIN_OUT, train_rows), (TEST_OUT, test_rows)]:
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in data:
            writer.writerow(expand(r))

print(f"\nTrain: {len(train_rows)} rows -> {TRAIN_OUT}")
print(f"Test:  {len(test_rows)} rows -> {TEST_OUT}")