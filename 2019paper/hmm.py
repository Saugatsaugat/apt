from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

BASE_DIR         = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}"

TRAIN_CSV  = "train.csv"
TEST_CSV = "test.csv"

N_STATES   = 6
N_OBS      = 11
LOG_ZERO   = -np.inf
SMOOTH_EPS = 1e-5

observation_mapping = {
    'disguised_exe_alert': 0, 'hash_alert': 1, 'domain_alert': 2,
    'ip_alert': 3, 'ssl_alert': 4, 'domain_flux_alert': 5,
    'brute_force_alert': 6, 'pass_hash_alert': 7,
    'scan_alert': 8, 'tor_alert': 9, 'nc_alert': 10
}

state_map = {
    'disguised_exe_alert': 0, 'hash_alert': 0, 'domain_alert': 0,
    'ip_alert': 1, 'ssl_alert': 1, 'domain_flux_alert': 1,
    'brute_force_alert': 2, 'pass_hash_alert': 2,
    'scan_alert': 3, 'tor_alert': 4, 'nc_alert': 5
}

def lse(log_vals: np.ndarray) -> float:
    log_vals = np.asarray(log_vals, dtype=np.float64)
    finite   = log_vals[np.isfinite(log_vals)]
    if finite.size == 0:
        return LOG_ZERO
    x_star = finite.max()
    return x_star + np.log(np.sum(np.exp(finite - x_star)))

def get_initial_hmm_params():
    # 80/20
    # A = np.array([
    #     [0.00001, 0.90992, 0.00001, 0.00001, 0.00001, 0.09004],
    #     [0.00001, 0.00001, 0.36903, 0.27357, 0.20256, 0.15483],
    #     [0.00001, 0.00001, 0.00001, 0.47948, 0.28706, 0.23343],
    #     [0.00001, 0.00001, 0.00001, 0.00001, 0.76741, 0.23255],
    #     [0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
    #     [0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
    # ])
    #
    # B = np.array([
    #     [0.61118, 0.30930, 0.07944, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
    #     [0.00001, 0.00001, 0.00001, 0.49472, 0.38064, 0.12455, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
    #     [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.70972, 0.29019, 0.00001, 0.00001, 0.00001],
    #     [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990, 0.00001, 0.00001],
    #     [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990, 0.00001],
    #     [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990],
    # ])
    #
    # pi = np.array([0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001])

    A = np.array([
        [0.00001, 0.89971, 0.00001, 0.00001, 0.00001, 0.10025],
        [0.00001, 0.00001, 0.29857, 0.30285, 0.22000, 0.17857],
        [0.00001, 0.00001, 0.00001, 0.34927, 0.36841, 0.28229],
        [0.00001, 0.00001, 0.00001, 0.00001, 0.84909, 0.15087],
        [0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
        [0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
    ])

    B = np.array([
        [0.64134, 0.30332, 0.05527, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
        [0.00001, 0.00001, 0.00001, 0.51567, 0.37854, 0.10571, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001],
        [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.67458, 0.32533, 0.00001, 0.00001, 0.00001],
        [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990, 0.00001, 0.00001],
        [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990, 0.00001],
        [0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001, 0.99990],
    ])

    pi = np.array([0.99995, 0.00001, 0.00001, 0.00001, 0.00001, 0.00001])

    A  /= A.sum(axis=1, keepdims=True)
    B  /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()
    return np.log(A), np.log(B), np.log(pi)

def forward(log_A, log_B, log_pi, obs):
    T, N = len(obs), log_A.shape[0]
    log_alpha = np.full((T, N), LOG_ZERO)
    log_alpha[0] = log_pi + log_B[:, obs[0]]
    for t in range(1, T):
        for j in range(N):
            log_alpha[t, j] = (lse(log_alpha[t-1] + log_A[:, j]) + log_B[j, obs[t]])
    log_L = lse(log_alpha[T - 1])
    return log_alpha, log_L

def backward(log_A, log_B, obs):
    T, N = len(obs), log_A.shape[0]
    log_beta = np.full((T, N), LOG_ZERO)
    log_beta[T - 1] = 0.0
    for t in range(T - 2, -1, -1):
        for i in range(N):
            log_beta[t, i] = lse(log_A[i, :] + log_B[:, obs[t + 1]] + log_beta[t + 1, :])
    return log_beta

def e_step(log_A, log_B, obs, log_alpha, log_beta, log_L):
    T, N = len(obs), log_A.shape[0]
    log_gamma = log_alpha + log_beta - log_L
    log_xi    = np.full((T - 1, N, N), LOG_ZERO)
    for t in range(T - 1):
        for i in range(N):
            log_xi[t, i, :] = (log_alpha[t, i] + log_A[i, :] + log_B[:, obs[t + 1]] + log_beta[t + 1, :] - log_L)
    return log_gamma, log_xi

def m_step(all_obs: list[np.ndarray], all_log_gamma: list[np.ndarray], all_log_xi: list[np.ndarray], N: int, M: int, weights: np.ndarray,) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    # K        = len(all_obs)
    log_eps  = np.log(SMOOTH_EPS)
    log_w    = np.log(weights.astype(np.float64))
    log_W    = np.log(weights.sum())

    log_pi_raw = np.array([lse(log_w + np.array([lg[0, i] for lg in all_log_gamma])) - log_W for i in range(N)])
    log_pi_smooth = np.array([lse(np.array([v, log_eps])) for v in log_pi_raw])
    new_log_pi    = log_pi_smooth - lse(log_pi_smooth)

    new_log_A = np.full((N, N), LOG_ZERO)
    for i in range(N):
        log_num_A = np.full(N, LOG_ZERO)
        for j in range(N):
            s_xi  = np.array([lse(lx[:, i, j]) for lx in all_log_xi])
            log_num_A[j] = lse(log_w + s_xi)

        # s_gam = np.array([lse(lg[:-1, i]) for lg in all_log_gamma])
        # log_den_A = lse(log_w + s_gam)
        log_num_A_smooth = np.array([lse(np.array([v, log_eps])) for v in log_num_A])
        new_log_A[i] = log_num_A_smooth - lse(log_num_A_smooth)

    new_log_B = np.full((N, M), LOG_ZERO)
    for j in range(N):
        log_num = np.full(M, LOG_ZERO)
        for v in range(M):
            inner_vals = []
            for k, (obs, lg) in enumerate(zip(all_obs, all_log_gamma)):
                mask = (obs == v)
                if np.any(mask):
                    inner_lse = lse(lg[mask, j])
                    inner_vals.append(log_w[k] + inner_lse)
            if inner_vals:
                log_num[v] = lse(np.array(inner_vals))

        log_num_smooth = np.array([lse(np.array([log_num[v], log_eps])) for v in range(M)])
        new_log_B[j] = log_num_smooth - lse(log_num_smooth)

    return new_log_pi, new_log_A, new_log_B

def baum_welch(all_obs: list[np.ndarray], N: int, M: int, log_A: np.ndarray, log_B: np.ndarray, log_pi: np.ndarray, weights: np.ndarray,epsilon: float = 1e-5,
    max_iters: int = 100_000, verbose: bool  = True) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, list[float]]:

    converged_at    = 0
    log_likelihoods = []

    for iteration in range(max_iters):
        all_log_gamma = []
        all_log_xi    = []
        total_logL    = 0.0

        for k, obs in enumerate(all_obs):
            log_alpha, log_L = forward(log_A, log_B, log_pi, obs)
            log_beta = backward(log_A, log_B, obs)
            log_gamma, log_xi = e_step(log_A, log_B, obs, log_alpha, log_beta, log_L)
            all_log_gamma.append(log_gamma)
            all_log_xi.append(log_xi)
            total_logL += weights[k] * log_L

        log_likelihoods.append(total_logL)

        if iteration > 0:
            delta = log_likelihoods[-1] - log_likelihoods[-2]
            if delta < -1e-6:
                print(f"  [WARNING] Log-likelihood DECREASED by {abs(delta):.2e} "
                      f"at iter {iteration} — possible numerical error.")
            if abs(delta) < epsilon:
                converged_at = iteration
                if verbose:
                    print(f"  Converged at iteration {iteration}.")
                break

        log_pi, log_A, log_B = m_step(all_obs, all_log_gamma, all_log_xi, N, M, weights)

    return log_pi, log_A, log_B, converged_at, log_likelihoods

def viterbi(log_pi, log_A, log_B, obs_seq):
    N = log_A.shape[0]
    T = len(obs_seq)
    log_delta = np.full((T, N), LOG_ZERO)
    psi       = np.zeros((T, N), dtype=int)
    log_delta[0] = log_pi + log_B[:, obs_seq[0]]
    for t in range(1, T):
        for j in range(N):
            scores           = log_delta[t-1] + log_A[:, j]
            psi[t, j]        = np.argmax(scores)
            log_delta[t, j]  = scores[psi[t, j]] + log_B[j, obs_seq[t]]
    states      = np.zeros(T, dtype=int)
    states[T-1] = np.argmax(log_delta[T - 1])
    for t in range(T - 2, -1, -1):
        states[t] = psi[t + 1, states[t + 1]]
    return states

def compute_table3_accuracy(log_pi, log_A, log_B, observation_sequences, true_state_sequences, k):
    n_correct, N_total = 0, 0
    for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
        if len(obs_seq) < k:
            continue
        pred_k = viterbi(log_pi, log_A, log_B, obs_seq[:k])
        if np.array_equal(pred_k, true_states[:k]):
            n_correct += 1
        N_total += 1
    accuracy = n_correct / N_total if N_total > 0 else 0.0
    return accuracy, n_correct, N_total

def forward_step_log(log_alpha_prev, log_A, log_B, o_t):
    N = log_A.shape[0]
    log_alpha_t = np.array([
        lse(log_alpha_prev + log_A[:, j]) + log_B[j, o_t]
        for j in range(N)
    ])
    log_alpha_t -= lse(log_alpha_t)
    return log_alpha_t

def algorithm3_next_step(log_pi, log_A, log_B, obs_seq):
    log_alpha = log_pi + log_B[:, obs_seq[0]]
    log_alpha -= lse(log_alpha)
    for o_t in obs_seq[1:]:
        log_alpha = forward_step_log(log_alpha, log_A, log_B, o_t)
    log_next = np.array([lse(log_alpha + log_A[:, j]) for j in range(log_A.shape[0])])
    log_next -= lse(log_next)
    sorted_idx = np.argsort(-log_next)
    return log_next, int(sorted_idx[0]), sorted_idx[:2]

def table4_next_step_accuracy(log_pi, log_A, log_B, observation_sequences, state_sequences, k):
    top1_correct, top2_correct, total = 0, 0, 0
    for obs_seq, true_states in zip(observation_sequences, state_sequences):
        if len(obs_seq) <= k:
            continue
        _, top1, top2 = algorithm3_next_step(log_pi, log_A, log_B, obs_seq[:k])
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
    plt.plot(log_likelihoods, linewidth=2, color='steelblue')
    plt.title("HMM Training Convergence — Weighted Log-Likelihood", fontsize=14)
    plt.xlabel("EM Iteration",          fontsize=12)
    plt.ylabel("Σ_k  w_k · log P(O^(k)|λ)", fontsize=12)
    plt.grid(True, alpha=0.4)
    plt.tight_layout()
    plt.savefig(BASE_DIR / "hmm_convergence.png", dpi=150)
    plt.show()
    print("  Plot saved -> hmm_convergence.png")

def load_weighted_training_sequences(csv_path: Path, obs_mapping: dict) -> tuple[list[np.ndarray], np.ndarray]:
    df = pd.read_csv(csv_path)
    obs_cols = ['Time_1', 'Time_2', 'Time_3', 'Time_4', 'Time_5']
    all_obs = []
    weights = []

    for _, row in df.iterrows():
        alerts = [row[c] for c in obs_cols if pd.notna(row[c])]
        encoded = [obs_mapping[a] for a in alerts if a in obs_mapping]
        if len(encoded) >= 2:
            all_obs.append(np.array(encoded, dtype=int))
            weights.append(int(row['count']))

    return all_obs, np.array(weights, dtype=np.float64)

def load_training_sequences(csv_path: Path) -> list[np.ndarray]:
    df = pd.read_csv(csv_path)
    sequences = []
    for _, row in df.iterrows():
        seq = row.dropna().astype(int).tolist()
        if len(seq) > 1:
            sequences.append(np.array(seq, dtype=int))
    return sequences

def load_test_scenario(csv_path, obs_mapping, st_map):
    df   = pd.read_csv(csv_path)
    rows = df.apply(lambda r: r.dropna().tolist(), axis=1).tolist()
    test_obs_seqs, true_state_seqs = [], []
    for row in rows:
        obs    = [obs_mapping[a] for a in row if a in obs_mapping]
        states = [st_map[a]      for a in row if a in st_map]
        if len(obs) >= 2:
            test_obs_seqs.append(np.array(obs,    dtype=int))
            true_state_seqs.append(np.array(states, dtype=int))
    return test_obs_seqs, true_state_seqs

def main():
    print(f"\n[1] Loading Training Data...")
    all_train_obs, weights = load_weighted_training_sequences(TRAIN_CSV, observation_mapping)
    print(f"  Unique sequences : {len(all_train_obs)}")

    print("\n[2] Initializing HMM parameters...")
    log_A, log_B, log_pi = get_initial_hmm_params()
    print("  Done")

    print("\n[3] Training Started...")
    log_pi_t, log_A_t, log_B_t, converged_at, log_likelihoods = baum_welch(
        all_obs   = all_train_obs,
        N         = N_STATES,
        M         = N_OBS,
        log_A     = log_A,
        log_B     = log_B,
        log_pi    = log_pi,
        weights   = weights,
        epsilon   = 1e-5,
        max_iters = 1000,
        verbose   = True,
    )

    print(f"\nConverged at iteration : {converged_at}")
    # np.set_printoptions(precision=2, suppress=False, linewidth=120)
    print(f"\nFinal A =\n{np.exp(log_A_t)}")
    # print(f"\n  Final A =\n{np.exp(log_A_t).round(6)}")
    print(f"\nFinal B =\n{np.exp(log_B_t)}")
    print(f"\nFinal Pi = {np.exp(log_pi_t)}")

    print(f"\n[4] Loading test scenarios from: {TEST_CSV}")
    test_obs_seqs, true_state_seqs = load_test_scenario(
        TEST_CSV, observation_mapping, state_map
    )
    print(f"Test instances: {len(test_obs_seqs)}")

    print("\n[5] Most Likely Stage Prediction (Table 3):")
    for k in [2, 3, 4, 5]:
        acc, n, N = compute_table3_accuracy(
            log_pi_t, log_A_t, log_B_t, test_obs_seqs, true_state_seqs, k
        )
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\n[6] Next Stage Prediction (Table 4):")
    for k in [2, 3, 4]:
        t1, t2, total = table4_next_step_accuracy(
            log_pi_t, log_A_t, log_B_t, test_obs_seqs, true_state_seqs, k=k
        )
        print(f"  k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

    print("\n[7] Plotting weighted log-likelihood convergence ...")
    plot_log_likelihood(log_likelihoods)


if __name__ == "__main__":
    main()