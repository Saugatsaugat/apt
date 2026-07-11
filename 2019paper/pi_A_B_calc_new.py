import csv
import numpy as np

TRAIN_FILE = "train.csv"
epsilon = 1e-1

observation_mapping = {'disguised_exe_alert': 0,'hash_alert': 1, 'domain_alert': 2,
                        'ip_alert': 3,'ssl_alert': 4, 'domain_flux_alert':5,
                        'brute_force_alert': 6, 'pass_hash_alert': 7,
                        "scan_alert": 8,
                        'tor_alert': 9,
                        'nc_alert': 10
                }
state_map = {'disguised_exe_alert': 0,'hash_alert': 0, 'domain_alert': 0,
                        'ip_alert': 1,'ssl_alert': 1, 'domain_flux_alert':1,
                        'brute_force_alert': 2, 'pass_hash_alert': 2,
                        "scan_alert": 3,
                        'tor_alert': 4,
                        'nc_alert': 5
         }

n_states = 6
n_obs = 11

pi_counts = np.zeros(n_states)
A_counts = np.zeros((n_states, n_states))
B_counts = np.zeros((n_states, n_obs))

rows = []
with open(TRAIN_FILE) as f:
    reader = csv.DictReader(f)
    for row in reader:
        seq = [row[f'Time_{i}'] for i in range(1,6)]
        seq = [x for x in seq if x.strip() != '']
        count = int(row['count'])
        rows.append((seq, count))

for seq, count in rows:
    states = [state_map[o] for o in seq]
    obs_ids = [observation_mapping[o] for o in seq]

    pi_counts[states[0]] += count

    for s, o in zip(states, obs_ids):
        B_counts[s, o] += count

    for t in range(len(states)-1):
        A_counts[states[t], states[t+1]] += count


pi_smoothed = pi_counts + epsilon
pi = pi_smoothed / pi_smoothed.sum()

A_smoothed = A_counts + epsilon
A = A_smoothed / A_smoothed.sum(axis=1, keepdims=True)

B_smoothed = B_counts + epsilon
B = B_smoothed / B_smoothed.sum(axis=1, keepdims=True)

np.set_printoptions(precision=5, suppress=True)
print("pi")
print(pi)

print("A")
print(A)

print("B")
print(B)
