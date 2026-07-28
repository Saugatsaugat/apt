import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

TRAIN_CSV = "train_old.csv"
TEST_CSV  = "test_old.csv"

# TRAIN_CSV = "verify/train_apt.csv"
# TEST_CSV  = "verify/test_apt.csv"

N_STATES = 6
N_OBS    = 11
SMOOTH_EPS = 1e-4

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
    # A = np.array([
    #     [0.0096, 0.8772, 0.0096, 0.0096, 0.0096, 0.0843],
    #     [0.0098, 0.0098, 0.3657, 0.2647, 0.2019, 0.1481],
    #     [0.0097, 0.0097, 0.0097, 0.4467, 0.3038, 0.2204],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.7373, 0.2242],
    #     [0.9524, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9524, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5528, 0.2900, 0.0831, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4619, 0.3348, 0.1292, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6473, 0.2702, 0.00001, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091]
    # ])
    #
    # pi = np.array([0.9524, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])
    # A = np.array([
    #     [0.0096, 0.8798, 0.0096, 0.0096, 0.0096, 0.0817],
    #     [0.0098, 0.0098, 0.3814, 0.2593, 0.1950, 0.1446],
    #     [0.0097, 0.0097, 0.0097, 0.4445, 0.2999, 0.2263],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.7241, 0.2374],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5454, 0.2889, 0.0917, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4584, 0.3360, 0.1315, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6288, 0.2886, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])
    #
    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    # A = np.array([
    #     [0.0096, 0.8628, 0.0096, 0.0096, 0.0096, 0.0987],
    #     [0.0098, 0.0098, 0.3676, 0.3718, 0.0582, 0.1828],
    #     [0.0097, 0.0097, 0.0097, 0.3291, 0.3017, 0.3401],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.6839, 0.2776],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5897, 0.2957, 0.0845, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4806, 0.1491, 0.1456, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6064, 0.3110, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])

    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])
    # A = np.array([
    #     [0.0096, 0.8793, 0.0096, 0.0096, 0.0096, 0.0822],
    #     [0.0098, 0.0098, 0.3708, 0.2536, 0.2067, 0.1492],
    #     [0.0097, 0.0097, 0.0097, 0.4408, 0.3013, 0.2288],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.7042, 0.2574],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5228, 0.3111, 0.0920, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4730, 0.3281, 0.1248, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6222, 0.2953, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])
    #
    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    # A = np.array([
    #     [0.0096, 0.8869, 0.0096, 0.0096, 0.0096, 0.0746],
    #     [0.0098, 0.0098, 0.4016, 0.3043, 0.1325, 0.1420],
    #     [0.0097, 0.0097, 0.0097, 0.4315, 0.2942, 0.2452],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.7434, 0.2182],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5266, 0.2957, 0.1037, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4010, 0.3793, 0.1456, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6302, 0.2873, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])
    #
    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    # A = np.array([
    #     [0.0096, 0.8793, 0.0096, 0.0096, 0.0096, 0.0822],
    #     [0.0098, 0.0098, 0.3708, 0.2536, 0.2067, 0.1492],
    #     [0.0097, 0.0097, 0.0097, 0.4408, 0.3013, 0.2288],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.7042, 0.2574],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5228, 0.3111, 0.0920, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4730, 0.3281, 0.1248, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6222, 0.2953, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])
    #
    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    # A = np.array([
    #     [0.0096, 0.8651, 0.0096, 0.0096, 0.0096, 0.0964],
    #     [0.0098, 0.0098, 0.2927, 0.2969, 0.2157, 0.1751],
    #     [0.0097, 0.0097, 0.0097, 0.3391, 0.3577, 0.2741],
    #     [0.0096, 0.0096, 0.0096, 0.0096, 0.8165, 0.1451],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    #     [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    # ])
    #
    # B = np.array([
    #     [0.5939, 0.2809, 0.0512, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0093, 0.0093, 0.0093, 0.4775, 0.3505, 0.0979, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
    #     [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6189, 0.2985, 0.0092, 0.0092, 0.0092],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
    #     [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    # ])
    #
    # pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    A = np.array([
        [0.0096, 0.8788, 0.0096, 0.0096, 0.0096, 0.0827],
        [0.0098, 0.0098, 0.3733, 0.2553, 0.2059, 0.1459],
        [0.0097, 0.0097, 0.0097, 0.4408, 0.3013, 0.2288],
        [0.0096, 0.0096, 0.0096, 0.0096, 0.7042, 0.2574],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    ])

    B = np.array([
        [0.5241, 0.3111, 0.0907, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0093, 0.0093, 0.0093, 0.4721, 0.3282, 0.1256, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6222, 0.2953, 0.0092, 0.0092, 0.0092],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    ])

    pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])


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

def baum_welch(obs, N, M, A, B, pi,
               epsilon=1e-5, max_iters=100_000, verbose=True):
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

def plot_log_likelihood(log_likelihoods):
    plt.figure(figsize=(9, 5))
    plt.plot(log_likelihoods, linewidth=2, color="steelblue")
    plt.title("HMM Training Convergence - Log-Likelihood", fontsize=14)
    plt.xlabel("EM Iteration", fontsize=12)
    plt.ylabel(r"$\sum_k \log P(O^{(k)}|\lambda)$", fontsize=12)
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

    print("\nMost Likely Stage Prediction (Table 3):")
    for k in [2, 3, 4, 5]:
        acc, n, N = compute_table3_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\nNext Stage Prediction (Table 4):")
    for k in [2, 3, 4]:
        t1, t2, total = table4_next_step_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

    # print("\nPlotting log-likelihood convergence ...")
    # plot_log_likelihood(log_likelihoods)

if __name__ == "__main__":
    main()