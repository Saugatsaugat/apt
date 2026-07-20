import pandas as pd
import numpy as np
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "2019paper"

TEST_CSV = FilePaths.FOLDER_PATH / current_folder_name / f"train_expanded.csv"

OBS_COLS = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]
observation_mapping = {
    "disguised_exe_alert": 0, "hash_alert": 1, "domain_alert": 2, "ip_alert": 3,
    "ssl_alert": 4, "domain_flux_alert": 5, "brute_force_alert": 6, "pass_hash_alert": 7,
    "scan_alert": 8, "tor_alert": 9, "nc_alert": 10,
}

state_map = {
    "disguised_exe_alert": 0, "hash_alert": 0, "domain_alert": 0,
    "ip_alert": 1, "ssl_alert": 1, "domain_flux_alert": 1,
    "brute_force_alert": 2, "pass_hash_alert": 2,
    "scan_alert": 3,
    "tor_alert": 4,
    "nc_alert": 5,
}

def get_initial_hmm_params():
    A = np.array([
        [0.0096, 0.8798, 0.0096, 0.0096, 0.0096, 0.0817],
        [0.0098, 0.0098, 0.3814, 0.2593, 0.1950, 0.1446],
        [0.0097, 0.0097, 0.0097, 0.4445, 0.2999, 0.2263],
        [0.0096, 0.0096, 0.0096, 0.0096, 0.7241, 0.2374],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    ])

    B = np.array([
        [0.5454, 0.2889, 0.0917, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0093, 0.0093, 0.0093, 0.4584, 0.3360, 0.1315, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6288, 0.2886, 0.0092, 0.0092, 0.0092],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    ])

    pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    return A, B, pi

def viterbi(pi, A, B, obs_seq):
    N = A.shape[0]
    T = len(obs_seq)
    delta = np.zeros((T, N))
    psi = np.zeros((T, N), dtype=int)

    delta[0] = pi * B[:, obs_seq[0]]
    for t in range(1, T):
        for j in range(N):
            scores = delta[t - 1] * A[:, j]
            psi[t, j] = np.argmax(scores)
            delta[t, j] = scores[psi[t, j]] * B[j, obs_seq[t]]

    states = np.zeros(T, dtype=int)
    states[T - 1] = np.argmax(delta[T - 1])
    for t in range(T - 2, -1, -1):
        states[t] = psi[t + 1, states[t + 1]]
    return states

def compute_table3_accuracy(pi, A, B, observation_sequences, true_state_sequences, k):
    n_correct, N_total = 0, 0
    for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
        if len(obs_seq) < k:
            continue
        obs_k, true_k = obs_seq[:k], true_states[:k]
        pred_k = viterbi(pi, A, B, obs_k)
        # print(f"obs: {true_k}, pred: {pred_k}")
        if np.array_equal(pred_k, true_k):
            n_correct += 1
        N_total += 1
    return (n_correct / N_total if N_total else 0.0), n_correct, N_total

# def compute_table3_accuracy(pi, A, B, observation_sequences, true_state_sequences, k):
#     n_correct, N_total = 0, 0
#     for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
#         if len(obs_seq) < k:
#             continue
#         pred_k = viterbi(pi, A, B, obs_seq)
#         # print(pred_k, true_states)
#         if np.array_equal(pred_k, true_states):
#             n_correct += 1
#         N_total += 1
#     accuracy = n_correct / N_total if N_total > 0 else 0.0
#     return accuracy, n_correct, N_total

def algorithm3_next_step(pi, A, B, obs_seq):
    N = A.shape[0]
    alpha = pi * B[:, obs_seq[0]]
    for o_t in obs_seq[1:]:
        alpha = np.array([np.sum(alpha * A[:, j]) * B[j, o_t] for j in range(N)])

    next_probs = np.array([np.sum(alpha * A[:, j]) for j in range(N)])
    sorted_idx = np.argsort(-next_probs)
    return next_probs, int(sorted_idx[0]), sorted_idx[:2]

def table4_next_step_accuracy(pi, A, B, observation_sequences, state_sequences, k):
    top1_correct, top2_correct, total = 0, 0, 0
    for obs_seq, true_states in zip(observation_sequences, state_sequences):
        if len(obs_seq) <= k:
            continue
        _, top1, top2 = algorithm3_next_step(pi, A, B, obs_seq[:k])
        true_next = true_states[k]
        if top1 == true_next:
            top1_correct += 1
        if true_next in top2:
            top2_correct += 1
        total += 1
    top1_acc = top1_correct / total if total else 0.0
    top2_acc = top2_correct / total if total else 0.0
    return top1_acc, top2_acc, total

def load_test_scenario(csv_path, obs_mapping, st_map):
    df = pd.read_csv(csv_path)
    df.columns = [c.strip() for c in df.columns]
    test_obs_seqs, true_state_seqs = [], []

    for _, row in df.iterrows():
        alerts = [str(row[c]).strip() for c in OBS_COLS if c in df.columns and pd.notna(row[c])]
        obs = []
        states = []
        for a in alerts:
            if a in obs_mapping:
                obs.append(obs_mapping[a])

            if a in st_map:
                states.append(st_map[a])

        test_obs_seqs.append(np.array(obs, dtype=int))
        true_state_seqs.append(np.array(states, dtype=int))

    return test_obs_seqs, true_state_seqs

if __name__ == "__main__":
    print("Loading Test Dataset..")
    test_obs_seqs, true_state_seqs = load_test_scenario(TEST_CSV, observation_mapping, state_map)

    A, B, pi = get_initial_hmm_params()

    print("\nMost Likely Stage Prediction (Table 3):")
    for k in [2, 3, 4, 5]:
        acc, n, N = compute_table3_accuracy(pi, A, B, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\nNext Stage Prediction (Table 4):")
    for k in [2, 3, 4]:
        t1, t2, total = table4_next_step_accuracy(pi, A, B, test_obs_seqs, true_state_seqs, k)
        print(f"  k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")