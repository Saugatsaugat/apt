import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

TRAIN_CSV = "data/train_expanded.csv"
TEST_CSV  = "data/test_expanded.csv"

N_STATES = 8
N_OBS    = 17
SMOOTH_EPS = 1e-2

STATE_NAMES = {
    0: "S0 Initial Access",
    1: "S1 Establish Foothold",
    2: "S2 Covering Tracks",
    3: "S3 Privilege Escalation",
    4: "S4 Lateral Movement",
    5: "S5 Data Collection & Preparation",
    6: "S6 Data Exfiltration",
    7: "S7 Non-Complete",
}
OBS_COLS = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5", "Time_6", "Time_7"]

observation_mapping = {
    'disguised_exe_alert': 0, 'file_hash_alert': 1, 'email_attachment_alert': 2,
    'backdoor_alert': 3, 'powershell_exe_alert': 4,
    'log_tamper_alert': 5, 'lolbins_alert': 6, 'process_injection_alert': 7,
    'brute_force_alert': 8, 'credential_dump_alert': 9,
    'pass_hash_alert': 10, 'wmi_alert': 11,
    'compressed_encrypted_data_alert': 12, 'data_stage_alert': 13,
    'dns_tunnel_alert': 14, 'tor_alert': 15,
    'nc_alert': 16
}

state_map = {
    'disguised_exe_alert': 0, 'file_hash_alert': 0, 'email_attachment_alert': 0,
    'backdoor_alert': 1, 'powershell_exe_alert': 1,
    'log_tamper_alert': 2, 'lolbins_alert': 2, 'process_injection_alert': 2,
    'brute_force_alert': 3, 'credential_dump_alert': 3,
    'pass_hash_alert': 4, 'wmi_alert': 4,
    'compressed_encrypted_data_alert': 5, 'data_stage_alert': 5,
    'dns_tunnel_alert': 6, 'tor_alert': 6,
    'nc_alert': 7
}

def get_initial_hmm_params():
    pi = np.array([
        0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093
    ])

    A = np.array([
        [0.0094, 0.3595, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5839],
        [0.0096, 0.0096, 0.7043, 0.0096, 0.0490, 0.0096, 0.0521, 0.1562],
        [0.0097, 0.0097, 0.0097, 0.7514, 0.0507, 0.0507, 0.0549, 0.0633],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.8798, 0.0094, 0.0094, 0.0636],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.6030, 0.0094, 0.3404],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5757, 0.3676],
        [0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093]
    ])

    B = np.array([
        [0.3619, 0.1192, 0.3960, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
         0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.4348, 0.4348, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.2822, 0.3166, 0.2784, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
         0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.3810, 0.4885, 0.0087, 0.0087, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4213, 0.4482, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4668, 0.4028,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
         0.4309, 0.4386, 0.0087],
        [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
         0.0086, 0.0086, 0.8621]
    ])
    A /= A.sum(axis=1, keepdims=True)
    B /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()
    return A, B, pi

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

    log_P = -np.sum(np.log(c))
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
                    print(f"  Converged at iteration {iteration}.")
                break

        pi, A, B = m_step(obs, gamma, xi, N, M)

    return pi, A, B, converged_at, log_likelihoods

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
        pred_k = viterbi(pi, A, B, obs_seq[:k])
        # print(pred_k, true_states)
        if np.array_equal(pred_k, true_states[:k]):
            n_correct += 1
        N_total += 1
    accuracy = n_correct / N_total if N_total > 0 else 0.0
    return accuracy, n_correct, N_total

def algorithm3_next_step(pi, A, B, obs_seq):
    N = A.shape[0]
    alpha = pi * B[:, obs_seq[0]]
    alpha /= alpha.sum()
    for o_t in obs_seq[1:]:
        alpha = (alpha @ A) * B[:, o_t]
        alpha /= alpha.sum()
    next_probs = alpha @ A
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

def plot_log_likelihood(log_likelihoods):
    plt.figure(figsize=(9, 5))
    plt.plot(log_likelihoods, linewidth=2, color="steelblue")
    plt.title("HMM Training Convergence - Log-Likelihood", fontsize=14)
    plt.xlabel("EM Iteration", fontsize=12)
    plt.ylabel(r"$\sum_k \log P(O|\lambda)$", fontsize=12)
    plt.grid(True, alpha=0.4)
    plt.tight_layout()
    plt.savefig("hmm_convergence.png", dpi=150)
    plt.show()
    print("  Plot saved -> hmm_convergence.png")

def load_training_sequences(csv_path, obs_mapping):
    df = pd.read_csv(csv_path)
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

def print_pi_A_B(log_likelihoods, iteration, pi, A, B):
    print(f"\nAt Iteration : {iteration}, "
          f"\tLog-Likelihood: {log_likelihoods[-1] if log_likelihoods else 'empty'}\t")
    print(f"A =\n{A}")
    print(f"B =\n{B}")
    print(f"Pi = {pi}")

def stage_level_accuracy(pi, A, B, obs_seqs, state_seqs):
    all_true, all_pred = [], []
    for obs_seq, true_states in zip(obs_seqs, state_seqs):
        pred = viterbi(pi, A, B, obs_seq)
        all_true.extend(true_states.tolist())
        all_pred.extend(pred.tolist())

    all_true = np.array(all_true)
    all_pred = np.array(all_pred)
    overall_acc = np.mean(all_true == all_pred)
    print("STAGE-LEVEL ACCURACY")
    print(f"Total individual stages evaluated : {len(all_true)}")
    print(f"Overall stage-level accuracy : {overall_acc*100:.2f}%")
    print()
    print(f"{'Stage':<30} {'Total':>6} {'Correct':>8} {'Accuracy':>10}")
    for s in range(N_STATES):
        mask    = (all_true == s)
        total   = mask.sum()
        correct = (all_pred[mask] == s).sum()
        acc     = correct / total if total > 0 else 0.0
        print(f"{STATE_NAMES[s]:<30} {total:>6} {correct:>8} {acc*100:>9.2f}%")

# def load_wide(path):
#     df = pd.read_csv(path)
#     df.columns = [c.strip() for c in df.columns]
#     obs_seqs, state_seqs = [], []
#     for _, row in df.iterrows():
#         alerts = [str(row[c]).strip() for c in OBS_COLS
#                   if c in df.columns and pd.notna(row[c])]
#         obs    = [observation_mapping[a] for a in alerts if a in observation_mapping]
#         states = [state_map[a]           for a in alerts if a in state_map]
#         obs_seqs.append(np.array(obs,    dtype=int))
#         state_seqs.append(np.array(states, dtype=int))
#     return obs_seqs, state_seqs

def main():
    print("\nLoading Training Data...")
    train_obs = load_training_sequences(TRAIN_CSV, observation_mapping)
    print(f"  Total observations in big sequence : {len(train_obs)}")

    print("\nInitializing HMM parameters...")
    A, B, pi = get_initial_hmm_params()
    print("Done")

    print("\nTraining Started...")
    pi_t, A_t, B_t, converged_at, log_likelihoods = baum_welch(
        obs=train_obs, N=N_STATES, M=N_OBS, A=A, B=B, pi=pi,
        epsilon=1e-5, max_iters=1000, verbose=True,
    )

    print(f"\nConverged at iteration : {converged_at}")
    print(f"\nFinal A =\n{A_t}")
    print(f"\nFinal B =\n{B_t}")
    print(f"\nFinal Pi = {pi_t}")

    print(f"\nLoading test scenarios from: {TEST_CSV}")
    test_obs_seqs, true_state_seqs = load_test_scenario( TEST_CSV, observation_mapping, state_map )

    print("\nSequence-level Accuracy (Table 3):")
    for k in [2, 3, 4, 5, 6, 7]:
        acc, n, N = compute_table3_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    # test_obs, test_states = load_wide(TEST_CSV)
    stage_level_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs)

    print("\nNext Stage Prediction (Table 4):")
    for k in [2, 3, 4, 5, 6]:
        t1, t2, total = table4_next_step_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

    print("\nPlotting log-likelihood convergence ...")
    plot_log_likelihood(log_likelihoods)

if __name__ == "__main__":
    main()