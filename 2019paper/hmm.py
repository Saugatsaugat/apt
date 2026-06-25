from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from config.constants import FilePaths

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"

BASE_DIR = FilePaths.FOLDER_PATH / current_folder_name /f"training_and_testing_{size}"
TRAIN_ENC_CSV = FilePaths.FOLDER_PATH/ current_folder_name / f"training_and_testing_{size}" / "encoded_train_of_APT.csv"
TEST_ENC_CSV = FilePaths.FOLDER_PATH/current_folder_name / f"training_and_testing_{size}" / "encoded_test_of_APT.csv"
TEST_SCENARIO_CSV = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_test.csv"

N_STATES  = 8
N_OBS     = 17
LOG_ZERO  = -np.inf
SMOOTH_EPS= 1e-8

observation_mapping = {
    'disguised_exe_alert': 0, 'file_hash_alert': 1,'email_attachment_alert': 2,
    'backdoor_alert': 3, 'powershell_exe_alert': 4,
    'log_tamper_alert': 5, 'lolbins_alert':  6,  'process_injection_alert': 7,
    'brute_force_alert': 8, 'credential_dump_alert': 9,
    'pass_hash_alert': 10, 'wmi_alert':  11,
    'compressed_encrypted_data_alert':  12, 'data_stage_alert': 13,
    'dns_tunnel_alert': 14, 'tor_alert':   15,
    'nc_alert': 16,
}

state_map = {
    'disguised_exe_alert': 0,'file_hash_alert': 0, 'email_attachment_alert': 0,
    'backdoor_alert': 1,'powershell_exe_alert': 1,
    'log_tamper_alert': 2, 'lolbins_alert': 2, 'process_injection_alert': 2,
    'brute_force_alert': 3, 'credential_dump_alert': 3,
    'pass_hash_alert': 4, 'wmi_alert':  4,
    'compressed_encrypted_data_alert':  5, 'data_stage_alert': 5,
    'dns_tunnel_alert': 6, 'tor_alert': 6,
    'nc_alert': 7,
}

def lse(log_vals: np.ndarray) -> float:
    log_vals = np.asarray(log_vals, dtype=np.float64)
    finite   = log_vals[np.isfinite(log_vals)]
    if finite.size == 0:
        return LOG_ZERO
    x_star = finite.max()
    return x_star + np.log(np.sum(np.exp(finite - x_star)))

# initial hmm parameters
def get_initial_hmm_params():
    A = np.array([
        [0.0014, 0.99,   0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0016],
        [0.0014, 0.0014, 0.49,   0.0014, 0.0014, 0.0014, 0.0016, 0.5   ],
        [0.0014, 0.0016, 0.0014, 0.42,   0.0014, 0.0014, 0.0014, 0.57  ],
        [0.0014, 0.0014, 0.0014, 0.0016, 0.47,   0.0014, 0.0014, 0.52  ],
        [0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.47,   0.0016, 0.52  ],
        [0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0016, 0.36,   0.63  ],
        [0.99,   0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0016],
        [0.99,   0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0016],
    ])

    B = np.array([
        [0.33, 0.33, 0.33, 0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0009],
        [0.002,0.002,0.002,0.5,   0.48,  0.002, 0.002, 0.001, 0.001, 0.001, 0.001, 0.001, 0.001, 0.001, 0.001, 0.001, 0.001 ],
        [0.0007,0.0007,0.0007,0.0007,0.0007,0.33,0.33,0.33,0.007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007,0.0007],
        [0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.51,0.48,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0016],
        [0.0006,0.0006,0.0006,0.0006,0.0016,0.0006,0.0006,0.0006,0.0006,0.0006,0.49,0.5,0.0006,0.0006,0.0006,0.0006,0.0006],
        [0.0016,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.48,0.51,0.0006,0.0006,0.0006],
        [0.0016,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.5,0.49,0.0006],
        [0.0006,0.0016,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.0006,0.99],
    ])

    pi = np.array([0.99, 0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0014, 0.0016])

    A  /= A.sum(axis=1, keepdims=True)
    B  /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()

    return np.log(A), np.log(B), np.log(pi)

def forward(log_A: np.ndarray, log_B: np.ndarray, log_pi: np.ndarray, obs: np.ndarray) -> tuple[np.ndarray, float]:

    T, N = len(obs), log_A.shape[0]
    log_alpha = np.full((T, N), LOG_ZERO)
    log_alpha[0] = log_pi + log_B[:, obs[0]]

    for t in range(1, T):
        for j in range(N):
            log_alpha[t, j] = lse(log_alpha[t-1] + log_A[:, j]) + log_B[j, obs[t]]

    log_L = lse(log_alpha[T-1])
    return log_alpha, log_L

def backward(log_A: np.ndarray, log_B: np.ndarray, obs: np.ndarray) -> np.ndarray:

    T, N = len(obs), log_A.shape[0]
    log_beta = np.full((T, N), LOG_ZERO)

    log_beta[T-1] = 0.0

    for t in range(T-2, -1, -1):
        for i in range(N):
            log_beta[t, i] = lse(log_A[i, :] + log_B[:, obs[t+1]] + log_beta[t+1, :])

    return log_beta

def e_step(log_A: np.ndarray, log_B: np.ndarray, obs: np.ndarray, log_alpha: np.ndarray, log_beta: np.ndarray, log_L: float) -> tuple[np.ndarray, np.ndarray]:

    T, N = len(obs), log_A.shape[0]

    log_gamma = log_alpha + log_beta - log_L

    log_xi = np.full((T-1, N, N), LOG_ZERO)
    for t in range(T-1):
        for i in range(N):
            log_xi[t, i, :] = (log_alpha[t, i] + log_A[i, :] + log_B[:, obs[t+1]] + log_beta[t+1, :] - log_L )

    return log_gamma, log_xi

def m_step(all_obs: list[np.ndarray], all_log_gamma: list[np.ndarray], all_log_xi:    list[np.ndarray], N: int, M: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:

    K = len(all_obs)
    log_eps  = np.log(SMOOTH_EPS)

    gamma1_stack = np.array([lg[0] for lg in all_log_gamma])   # (K, N)
    new_log_pi = np.array([
        lse(gamma1_stack[:, i]) - np.log(K)
        for i in range(N)
    ])

    new_log_A = np.full((N, N), LOG_ZERO)
    for i in range(N):
        den_vals = [lse(lg[:-1, i]) for lg in all_log_gamma]   # t=0..T-2
        log_den_i = lse(np.array(den_vals))

        for j in range(N):
            num_vals = [lse(lx[:, i, j]) for lx in all_log_xi]
            new_log_A[i, j] = lse(np.array(num_vals)) - log_den_i

    new_log_B = np.full((N, M), LOG_ZERO)
    for j in range(N):
        den_vals = [lse(lg[:, j]) for lg in all_log_gamma]     # all T steps
        log_den_j = lse(np.array(den_vals))

        log_num = np.full(M, LOG_ZERO)
        for k in range(M):
            num_vals = []
            for obs, lg in zip(all_obs, all_log_gamma):
                mask = (obs == k)
                if np.any(mask):
                    num_vals.append(lse(lg[mask, j]))
            if num_vals:
                log_num[k] = lse(np.array(num_vals))

        log_num_smooth = np.array([
            lse(np.array([log_num[k], log_eps]))
            for k in range(M)
        ])

        log_new_den = lse(log_num_smooth)
        new_log_B[j] = log_num_smooth - log_new_den

    return new_log_pi, new_log_A, new_log_B

def baum_welch(all_obs:   list[np.ndarray], N: int, M: int, log_A: np.ndarray, log_B: np.ndarray, log_pi: np.ndarray, epsilon: float = 1e-5, max_iters: int = 100_000,
               verbose:   bool  = True) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, list[float]]:
    converged_at     = 0
    log_likelihoods  = []

    for iteration in range(max_iters):
        all_log_gamma = []
        all_log_xi    = []
        total_logL    = 0.0

        for obs in all_obs:
            log_alpha, log_L = forward(log_A, log_B, log_pi, obs)
            log_beta = backward(log_A, log_B, obs)
            log_gamma, log_xi = e_step(log_A, log_B, obs, log_alpha, log_beta, log_L)
            all_log_gamma.append(log_gamma)
            all_log_xi.append(log_xi)
            total_logL += log_L

        log_likelihoods.append(total_logL)

        # if verbose and (iteration % 100 == 0 or iteration < 10):
        #     print(f"  Iter {iteration:6d}  |  log-likelihood = {total_logL:.6f}")

        if iteration > 0:
            '''
            Baum-Welch is a special case of the EM algorithm. EM has a mathematical proof that says:
            log_likelihood at iteration (m+1)  >=  log_likelihood at iteration (m)
            Every single iteration must stay the same or increase. Never decrease. This is not optional — it is a mathematical guarantee.
            So if it decreases, something is wrong in the code.
            
            delta > 0  →  increased   (good, expected)
            delta = 0  →  flat        (good, converging)
            delta < 0  →  DECREASED   (bad, should never happen)
            
            Why -1e-6 and not 0?
            Floating point arithmetic is not perfectly exact. A tiny decrease like -0.000000001 can happen purely from rounding — not from a real bug.
            if warning msg: something went wrong in the M-step.
            '''
            delta = log_likelihoods[-1] - log_likelihoods[-2]
            if delta < -1e-6:
                # -1e-6
                print(f"  [WARNING] Log-likelihood DECREASED by {abs(delta):.2e} "
                      f"at iter {iteration} — possible numerical error.")
            if abs(delta) < epsilon:
                converged_at = iteration
                if verbose:
                    print(f"  Converged at iteration {iteration}.")
                break

        log_pi, log_A, log_B = m_step(all_obs, all_log_gamma, all_log_xi, N, M)

    return log_pi, log_A, log_B, converged_at, log_likelihoods

def viterbi(log_pi:  np.ndarray, log_A:   np.ndarray, log_B:   np.ndarray, obs_seq: np.ndarray) -> np.ndarray:

    N = log_A.shape[0]
    T = len(obs_seq)

    log_delta = np.full((T, N), LOG_ZERO)
    psi       = np.zeros((T, N), dtype=int)

    log_delta[0] = log_pi + log_B[:, obs_seq[0]]

    for t in range(1, T):
        for j in range(N):
            scores        = log_delta[t-1] + log_A[:, j]
            psi[t, j]     = np.argmax(scores)
            log_delta[t, j] = scores[psi[t, j]] + log_B[j, obs_seq[t]]

    states       = np.zeros(T, dtype=int)
    states[T-1]  = np.argmax(log_delta[T-1])
    for t in range(T-2, -1, -1):
        states[t] = psi[t+1, states[t+1]]

    return states

'''
Given only the first k alerts of an APT attack, can the HMM correctly identify what stage the attacker is at after those k steps?
Might be a good measure.
'''
# def compute_table3_accuracy(log_pi, log_A, log_B, observation_sequences, true_state_sequences, k):
#     n_correct = 0
#     N_total   = 0
#
#     for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
#         if len(obs_seq) < k:
#             continue
#
#         obs_k        = obs_seq[:k]
#         truth_final  = true_states[k - 1]
#
#         pred_k       = viterbi(log_pi, log_A, log_B, obs_k)
#         pred_final   = pred_k[-1]
#
#         if pred_final == truth_final:
#             n_correct += 1
#         N_total += 1
#
#     accuracy = n_correct / N_total if N_total > 0 else 0.0
#     return accuracy, n_correct, N_total

def compute_table3_accuracy(log_pi, log_A, log_B, observation_sequences, true_state_sequences, k):
    n_correct = 0
    N_total =0
    for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
        if len(obs_seq) < k:
            continue

        obs_k = obs_seq[:k]
        pred_k = viterbi(log_pi, log_A, log_B, obs_k)

        if np.array_equal(pred_k, true_states[:k]):
            n_correct += 1
        N_total += 1

    accuracy = n_correct / N_total if N_total > 0 else 0.0
    return accuracy, n_correct, N_total

def forward_step_log(log_alpha_prev: np.ndarray, log_A: np.ndarray, log_B: np.ndarray, o_t: int) -> np.ndarray:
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

    log_next = np.array([
        lse(log_alpha + log_A[:, j])
        for j in range(log_A.shape[0])
    ])
    log_next -= lse(log_next)

    sorted_idx = np.argsort(-log_next)
    top1 = int(sorted_idx[0])
    top2 = sorted_idx[:2]

    return log_next, top1, top2

def table4_next_step_accuracy(log_pi, log_A, log_B, observation_sequences, state_sequences, k):
    top1_correct = 0
    top2_correct = 0
    total        = 0

    for obs_seq, true_states in zip(observation_sequences, state_sequences):
        if len(obs_seq) <= k:
            continue

        obs_k  = obs_seq[:k]
        true_next = true_states[k]

        _, top1, top2 = algorithm3_next_step(log_pi, log_A, log_B, obs_k)

        if top1 == true_next:
            top1_correct += 1
        if true_next in top2:
            top2_correct += 1
        total += 1

    top1_acc = top1_correct / total if total else 0.0
    top2_acc = top2_correct / total if total else 0.0
    return top1_acc, top2_acc, total

def plot_log_likelihood(log_likelihoods: list[float]):
    plt.figure(figsize=(9, 5))
    plt.plot(log_likelihoods, linewidth=2, color='steelblue')
    plt.title("HMM Training Convergence (Log-Likelihood)", fontsize=14)
    plt.xlabel("EM Iteration",    fontsize=12)
    plt.ylabel("Total log P(O|λ)", fontsize=12)
    plt.grid(True, alpha=0.4)
    plt.tight_layout()
    plt.savefig(BASE_DIR / "hmm_convergence.png", dpi=150)
    plt.show()
    print("  Plot saved -> hmm_convergence.png")

def load_training_sequences(csv_path: Path) -> list[np.ndarray]:
    df = pd.read_csv(csv_path)
    sequences = []
    for _, row in df.iterrows():
        seq = row.dropna().astype(int).tolist()
        if len(seq) > 2:
            sequences.append(np.array(seq, dtype=int))
    return sequences

def load_test_scenario(csv_path: Path, obs_mapping: dict, st_map: dict) -> tuple[list, list]:
    df = pd.read_csv(csv_path)
    rows = df.apply(lambda r: r.dropna().tolist(), axis=1).tolist()

    test_obs_seqs  = []
    true_state_seqs = []
    for row in rows:
        obs   = [obs_mapping[a] for a in row if a in obs_mapping]
        states= [st_map[a]      for a in row if a in st_map]
        if len(obs) >= 2:
            test_obs_seqs.append(np.array(obs,    dtype=int))
            true_state_seqs.append(np.array(states, dtype=int))

    return test_obs_seqs, true_state_seqs

def main():

    print(f"\n[1] Loading Training Data: {TRAIN_ENC_CSV}")
    all_train_obs = load_training_sequences(TRAIN_ENC_CSV)
    print(f"Training Data loaded")

    print("\n[2] Initializing HMM parameters")
    log_A, log_B, log_pi = get_initial_hmm_params()
    print(f"Completed")

    print("\n[3] Baum-Welch Starts")
    log_pi_t, log_A_t, log_B_t, converged_at, log_likelihoods = baum_welch(
        all_obs   = all_train_obs,
        N         = N_STATES,
        M         = N_OBS,
        log_A     = log_A,
        log_B     = log_B,
        log_pi    = log_pi,
        epsilon   = 1e-5,
        max_iters = 100_000,
        verbose   = True,
    )

    print(f"\n  Converged at iteration : {converged_at}")
    # print(f"  Final log-likelihood   : {log_likelihoods[-1]:.6f}")
    print(f"\n  Final A =\n{np.exp(log_A_t).round(6)}")
    print(f"\n  Final B =\n{np.exp(log_B_t).round(6)}")
    print(f"\n  Final Pi = {np.exp(log_pi_t).round(6)}")

    print(f"\n[4] Loading test scenarios from: {TEST_SCENARIO_CSV}")
    test_obs_seqs, true_state_seqs = load_test_scenario(TEST_SCENARIO_CSV, observation_mapping, state_map)
    print(f"Test scenarios loaded")

    print("\n[5] Most Likely Stage Prediction (Table 3):")
    for k in [3, 4, 5, 6, 7]:
        acc, n, N = compute_table3_accuracy(
            log_pi_t, log_A_t, log_B_t,
            test_obs_seqs, true_state_seqs, k
        )
        print(f"  k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\n[6] Next Stage Prediction (Table 4):")
    for k in [3, 4, 5, 6]:
        t1, t2, total = table4_next_step_accuracy(
            log_pi_t, log_A_t, log_B_t,
            test_obs_seqs, true_state_seqs, k=k
        )
        print(f"  k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

    print("\n[7] Plotting log-likelihood convergence …")
    plot_log_likelihood(log_likelihoods)


if __name__ == "__main__":
    main()