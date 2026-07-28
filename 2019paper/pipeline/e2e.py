import pandas as pd
from sklearn.model_selection import train_test_split
import csv
import numpy as np

INPUT_APT_SCENARIOS_FILE = "unique_sequences.csv"
TRAIN_OUTPUT_FILE = "train_expanded.csv"
TEST_OUTPUT_FILE = "test_expanded.csv"
OBS_MAP = {
    'disguised_exe_alert': "o1", 'hash_alert': "o2",  'domain_alert': "o3", 'ip_alert': "o4", 'ssl_alert': "o5",  'domain_flux_alert': "o6",
    'brute_force_alert': "o7",    'pass_hash_alert': "o8", 'scan_alert': "o9", 'tor_alert': "o10", 'nc_alert': "o11",
}

STATE_MAP = {
    'disguised_exe_alert': "S1", 'hash_alert': "S1", 'domain_alert': "S1",
    'ip_alert': "S2", 'ssl_alert': "S2",'domain_flux_alert': "S2",
    'brute_force_alert': "S3",    'pass_hash_alert': "S3",
    'scan_alert': "S4",
    'tor_alert': "S5",
    'nc_alert': "S6",
}
STATE_INDEX = {"S1": 0,"S2": 1,"S3": 2,"S4": 3,"S5": 4,"S6": 5}
OBS_INDEX = {"o1": 0,"o2": 1,"o3": 2,"o4": 3,"o5": 4,"o6": 5,"o7": 6,"o8": 7,"o9": 8,"o10": 9,"o11": 10}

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


N = 6
M = 11
EPSILON = 1e-2
SMOOTH_EPS = 1e-4

def split_data_random():

    df = pd.read_csv(INPUT_APT_SCENARIOS_FILE)
    train_df, test_df = train_test_split(df, test_size=0.5, shuffle=True )

    train_df = train_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    rename_map = {f'step_{i}': f'Time_{i}' for i in range(1, 6)}

    train_df = train_df.rename(columns=rename_map)
    test_df = test_df.rename(columns=rename_map)

    return create_train_test_expand_dataset(train_df, test_df)

def create_train_test_expand_dataset(train_df, test_df):
    expanded_train_df = train_df.loc[train_df.index.repeat(train_df["count"])].reset_index(drop=True)
    expanded_train_df = expanded_train_df.drop(columns=["count"])
    expanded_train_df.to_csv(TRAIN_OUTPUT_FILE, index=False)

    expanded_test_df = test_df.loc[test_df.index.repeat(test_df["count"])].reset_index(drop=True)
    expanded_test_df = expanded_test_df.drop(columns=["count"])
    # expanded_test_df.to_csv(TEST_OUTPUT_FILE, index=False)

    return expanded_train_df, expanded_test_df

def load_dataset(path):
    data = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            obs_seq, state_seq = [], []
            for col in ["Time_1","Time_2","Time_3","Time_4","Time_5"]:
                alert = row[col].strip()
                if alert:
                    obs_seq.append(OBS_MAP[alert])
                    state_seq.append(STATE_MAP[alert])
            # weight = int(row["count"])
            weight = 1
            data.append((obs_seq, state_seq, weight))
    return data

def estimate_hmm(data):
    W = sum(w for _, _, w in data)

    pi_num  = np.zeros(N)
    A_num   = np.zeros((N, N))
    A_den   = np.zeros(N)
    B_num   = np.zeros((N, M))
    B_den   = np.zeros(N)

    for obs_seq, state_seq, w in data:
        T = len(obs_seq)

        i0 = STATE_INDEX[state_seq[0]]
        pi_num[i0] += w

        for t in range(T - 1):
            i = STATE_INDEX[state_seq[t]]
            j = STATE_INDEX[state_seq[t + 1]]
            A_num[i, j] += w
            A_den[i] += w

        for t in range(T):
            j = STATE_INDEX[state_seq[t]]
            obs = OBS_INDEX[obs_seq[t]]
            B_num[j, obs] += w
            B_den[j] += w

    pi = pi_num / W
    A = np.zeros((N, N))
    for i in range(N):
        if A_den[i] > 0:
            A[i] = A_num[i] / A_den[i]

    B = np.zeros((N, M))
    for j in range(N):
        if B_den[j] > 0:
            B[j] = B_num[j] / B_den[j]

    A[4] = np.zeros(N); A[4][0] = 1.0
    A[5] = np.zeros(N); A[5][0] = 1.0

    pi[pi == 0] = EPSILON
    pi /= pi.sum()

    for i in range(N):
        A[i][A[i] == 0] = EPSILON
        A[i] /= A[i].sum()

    for j in range(N):
        B[j][B[j] == 0] = EPSILON
        B[j] /= B[j].sum()

    return pi, A, B, W

def load_training_sequences(df, obs_mapping):
    df.columns = [c.strip() for c in df.columns]

    big_sequence = []
    for _, row in df.iterrows():
        for c in OBS_COLS:
            if c not in df.columns or pd.isna(row[c]):
                continue
            a = str(row[c]).strip()
            if a in obs_mapping:
                big_sequence.append(obs_mapping[a])

    return np.array(big_sequence, dtype=int)

def forward(A, B, pi, obs):
    T, N = len(obs), A.shape[0]
    alpha = np.zeros((T, N))
    c = np.zeros(T)

    raw = pi * B[:, obs[0]]
    c[0] = 1.0 / np.sum(raw)
    alpha[0] = raw * c[0]

    for t in range(1, T):
        for j in range(N):
            alpha[t, j] = np.sum(alpha[t - 1] * A[:, j]) * B[j, obs[t]]
        c[t] = 1.0 / np.sum(alpha[t])
        alpha[t] *= c[t]

    log_P = -np.sum(np.log(c))  # true log P(O|lambda), never underflows
    return alpha, log_P

def backward(A, B, obs):
    T, N = len(obs), A.shape[0]
    beta = np.zeros((T, N))
    beta[T - 1] = 1.0
    for t in range(T - 2, -1, -1):
        for i in range(N):
            beta[t, i] = np.sum(A[i, :] * B[:, obs[t + 1]] * beta[t + 1, :])
        s = np.sum(beta[t])
        beta[t] /= s
    return beta

def compute_gamma_xi(A, B, obs, alpha, beta):
    T, N = len(obs), A.shape[0]

    raw_gamma = alpha * beta
    gamma = raw_gamma / raw_gamma.sum(axis=1, keepdims=True)

    xi = np.zeros((T - 1, N, N))
    for t in range(T - 1):
        raw = (alpha[t][:, None] * A) * (B[:, obs[t + 1]] * beta[t + 1])[None, :]
        xi[t] = raw / raw.sum()
    return gamma, xi

def m_step(obs, gamma, xi, N, M):

    new_pi = gamma[0].copy()
    new_pi = new_pi + SMOOTH_EPS
    new_pi = new_pi / new_pi.sum()

    xi_sum = xi.sum(axis=0)
    new_A = np.zeros((N, N))
    for i in range(N):
        row = xi_sum[i] + SMOOTH_EPS
        new_A[i] = row / row.sum()

    obs_prefix = obs[:-1]
    gamma_prefix = gamma[:-1]
    new_B = np.zeros((N, M))
    for j in range(N):
        num = np.zeros(M)
        for v in range(M):
            mask = (obs_prefix == v)
            if np.any(mask):
                num[v] = np.sum(gamma_prefix[mask, j])
        row = num + SMOOTH_EPS
        new_B[j] = row / row.sum()

    return new_pi, new_A, new_B

def baum_welch(obs, N, M, A, B, pi, epsilon=1e-5, max_iters=100_000, verbose=True):
    converged_at = 0
    log_likelihoods = []

    for iteration in range(max_iters):
        # print_pi_A_B(log_likelihoods, iteration, pi, A, B)
        alpha, log_P = forward(A, B, pi, obs)
        beta = backward(A, B, obs)
        gamma, xi = compute_gamma_xi(A, B, obs, alpha, beta)

        log_likelihoods.append(log_P)

        if iteration > 0:
            delta = log_likelihoods[-1] - log_likelihoods[-2]
            if delta < -1e-6:
                print(f"  [WARNING] Log-likelihood DECREASED by {abs(delta):.2e} "
                      f"at iter {iteration} - possible numerical error.")
            if abs(delta) < epsilon:
                converged_at = iteration
                if verbose:
                    pass
                    # print(f"  Converged at iteration {iteration}.")
                break

        pi, A, B = m_step(obs, gamma, xi, N, M)

    return pi, A, B, converged_at, log_likelihoods

def load_training_sequences(df, obs_mapping):
    df.columns = [c.strip() for c in df.columns]

    big_sequence = []
    for _, row in df.iterrows():
        for c in OBS_COLS:
            if c not in df.columns or pd.isna(row[c]):
                continue
            a = str(row[c]).strip()
            if a in obs_mapping:
                big_sequence.append(obs_mapping[a])

    return np.array(big_sequence, dtype=int)

def load_test_scenario(df, obs_mapping, st_map):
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
        pred_k = viterbi(pi, A, B, obs_seq)
        # print(pred_k, true_states)
        if np.array_equal(pred_k, true_states):
            n_correct += 1
        N_total += 1
    accuracy = n_correct / N_total if N_total > 0 else 0.0
    return accuracy, n_correct, N_total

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

if __name__ == "__main__":
    while(True):
        i = 1
        print(i)
        display = False

        expanded_train_df, expanded_test_df = split_data_random()
        data = load_dataset(TRAIN_OUTPUT_FILE)
        pi, A, B, W = estimate_hmm(data)

        train_obs = load_training_sequences(expanded_train_df, observation_mapping)

        pi_t, A_t, B_t, converged_at, log_likelihoods = baum_welch( obs=train_obs, N=N, M=M, A=A, B=B, pi=pi, epsilon=1e-5, max_iters=1000, verbose=True)

        test_obs_seqs, true_state_seqs = load_test_scenario(expanded_test_df, observation_mapping, state_map)

        for k in [2, 3, 4, 5]:
            acc, n, N = compute_table3_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
            if k==2 and acc < 0.95:
                expanded_train_df.to_csv(f"data/train_{i}.csv", index=False)
                expanded_test_df.to_csv(f"data/test_{i}.csv", index=False)
                i = i+1
                display = True
                print(f"{acc} at k = {k}")

        for k in [2, 3, 4]:
            t1, t2, total = table4_next_step_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
            if display:
                print(f"k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

