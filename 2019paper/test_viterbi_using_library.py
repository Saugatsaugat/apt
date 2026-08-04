import pandas as pd
import numpy as np
from hmmlearn import hmm

TEST_CSV = "apt_scenario_structured_3676.csv"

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


def load_test_scenario(csv_path, obs_mapping, st_map):
    df = pd.read_csv(csv_path)
    df.columns = [c.strip() for c in df.columns]

    obs_seqs, state_seqs = [], []
    for _, row in df.iterrows():
        alerts = [str(row[c]).strip() for c in OBS_COLS if c in df.columns and pd.notna(row[c])]

        obs, states = [], []
        for a in alerts:
            if a in obs_mapping:
                obs.append(obs_mapping[a])
            if a in st_map:
                states.append(st_map[a])

        obs_seqs.append(np.array(obs, dtype=int))
        state_seqs.append(np.array(states, dtype=int))

    return obs_seqs, state_seqs


def viterbi_manual(pi, A, B, obs_seq):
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

def viterbi_hmmlearn(pi, A, B, obs_seq):
    n_states = A.shape[0]
    n_symbols = B.shape[1]

    pi_norm = pi / pi.sum()
    A_norm = A / A.sum(axis=1, keepdims=True)
    B_norm = B / B.sum(axis=1, keepdims=True)

    model = hmm.CategoricalHMM(n_components=n_states, n_features=n_symbols, init_params="")
    model.startprob_ = pi_norm
    model.transmat_ = A_norm
    model.emissionprob_ = B_norm

    obs = np.array(obs_seq, dtype=int).reshape(-1, 1)
    _, states = model.decode(obs, algorithm="viterbi")
    print (obs, states)
    return states

def compare_viterbi(pi, A, B, obs_seqs, true_state_seqs):
    n_match, n_total, n_skipped = 0, 0, 0
    mismatches = []

    for i, (obs_seq, true_states) in enumerate(zip(obs_seqs, true_state_seqs)):
        if len(obs_seq) == 0:
            n_skipped += 1
            continue

        manual_states = viterbi_manual(pi, A, B, obs_seq)
        lib_states = viterbi_hmmlearn(pi, A, B, obs_seq)

        n_total += 1
        if np.array_equal(manual_states, lib_states):
            n_match += 1
        else:
            mismatches.append((i, obs_seq.tolist(), manual_states.tolist(), lib_states.tolist()))

    print(f"Sequences compared : {n_total}")
    print(f"Skipped (empty)    : {n_skipped}")
    print(f"Manual == hmmlearn : {n_match}/{n_total}")

    if mismatches:
        print(f"\nFound {len(mismatches)} mismatch(es), showing first 5:")
        for idx, obs_seq, manual, lib in mismatches[:5]:
            print(f"  row {idx}: obs={obs_seq}")
            print(f"    manual  : {manual}")
            print(f"    hmmlearn: {lib}")
    else:
        print("\nAll sequences match between manual Viterbi and hmmlearn.")

    return mismatches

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

if __name__ == "__main__":
    A, B, pi = get_initial_hmm_params()

    print("Loading and transforming dataset...")
    obs_seqs, true_state_seqs = load_test_scenario(TEST_CSV, observation_mapping, state_map)
    print(f"Loaded {len(obs_seqs)} sequences from {TEST_CSV}\n")

    print("Comparing manual Viterbi vs hmmlearn Viterbi:\n")
    compare_viterbi(pi, A, B, obs_seqs, true_state_seqs)