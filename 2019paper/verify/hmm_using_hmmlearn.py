import numpy as np
import pandas as pd
from hmmlearn import hmm

TRAIN_CSV = "..//train_expanded.csv"
TEST_CSV  = "..//test_expanded.csv"

# TRAIN_CSV = "train_apt.csv"
# TEST_CSV  = "test_apt.csv"


N_STATES = 6
N_OBS    = 11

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

def get_trained_hmm_param():
    A = np.array(
        [[1.90093439e-05, 8.97255075e-01, 1.90129540e-05, 1.90124576e-05, 1.91520888e-05, 1.02668738e-01],
         [2.11843103e-05, 2.11844352e-05, 3.74859461e-01, 3.79324334e-01, 5.97461979e-02, 1.86027639e-01],
         [5.65017572e-05, 5.64956008e-05, 5.65017597e-05, 3.39027720e-01, 3.12813081e-01, 3.47989700e-01],
         [4.18245927e-05, 4.18210964e-05, 4.18211188e-05, 4.18321510e-05, 7.16463820e-01, 2.83368881e-01],
         [3.92317929e-05, 3.92308239e-05, 3.92308237e-05, 3.92312029e-05, 3.92315886e-05, 9.99803844e-01],
         [9.99814953e-01, 3.70075442e-05, 3.70100488e-05, 3.70102936e-05, 3.70098963e-05, 3.70095686e-05]])

    B = np.array(
        [[6.36767970e-01, 2.71825288e-01, 9.12546820e-02, 1.90074794e-05, 1.90074533e-05, 1.90074689e-05,
          1.90074972e-05, 1.90074806e-05,
          1.90075856e-05, 1.90074322e-05, 1.90074323e-05],
         [2.11830229e-05, 2.11815045e-05, 2.11815046e-05, 5.18968036e-01, 3.19861896e-01, 1.61000609e-01,
          2.11817559e-05, 2.11818419e-05,
          2.11817494e-05, 2.11815044e-05, 2.11857715e-05],
         [5.65058413e-05, 5.64792544e-05, 5.64792550e-05, 5.64822785e-05, 5.64813337e-05, 5.64851880e-05,
          6.60534306e-01, 3.38863960e-01,
          1.49855736e-04, 5.64824448e-05, 5.64824458e-05],
         [4.18243787e-05, 4.18123398e-05, 4.18123398e-05, 4.18136656e-05, 4.18131823e-05, 4.18172519e-05,
          2.85701085e-04, 9.21817979e-05,
          9.99287596e-01, 4.18140885e-05, 4.18140889e-05],
         [3.92231300e-05, 3.92231289e-05, 3.92231290e-05, 3.92231288e-05, 3.92231288e-05, 3.92231289e-05,
          3.92236538e-05, 3.92236494e-05,
          3.92242320e-05, 9.92223841e-01, 7.42314897e-03],
         [3.70002596e-05, 3.70002586e-05, 3.70002586e-05, 3.70013202e-05, 3.70012243e-05, 3.70019614e-05,
          3.70016333e-05, 3.70016220e-05,
          3.70018323e-05, 1.88433907e-04, 9.99478556e-01]])

    pi = np.array([0.95282507, 0.00943453, 0.00943679, 0.00943569, 0.00943396, 0.00943396])

    return pi, A, B

def get_initial_hmm_params():
    A = np.array([
        [0.0096, 0.8252, 0.0096, 0.0096, 0.0096, 0.1364],
        [0.0098, 0.0098, 0.3946, 0.2991, 0.1620, 0.1246],
        [0.0097, 0.0097, 0.0097, 0.4190, 0.3679, 0.1840],
        [0.0096, 0.0096, 0.0096, 0.0096, 0.7318, 0.2297],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
        [0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095],
    ])

    B = np.array([
        [0.4848, 0.3805, 0.0606, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0093, 0.0093, 0.0093, 0.3806, 0.3845, 0.1609, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.0092, 0.6857, 0.2318, 0.0092, 0.0092, 0.0092],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091, 0.0091],
        [0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.0091, 0.9091],
    ])

    pi = np.array([0.9523, 0.0095, 0.0095, 0.0095, 0.0095, 0.0095])

    A /= A.sum(axis=1, keepdims=True)
    B /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()
    return A, B, pi

# def train_hmm_with_hmmlearn(obs_seqs, N, M, A_init, B_init, pi_init, n_iter=1000, tol=1e-5, verbose=True):
#     lengths = [len(s) for s in obs_seqs]
#     flat_obs = np.concatenate(obs_seqs).reshape(-1, 1)
#
#     model = hmm.CategoricalHMM(
#         n_components=N,
#         n_features=M,
#         n_iter=n_iter,
#         tol=tol,
#         init_params="",
#         params="ste",
#         verbose=verbose,
#     )
#     model.startprob_ = pi_init.copy()
#     model.transmat_ = A_init.copy()
#     model.emissionprob_ = B_init.copy()
#
#     model.fit(flat_obs, lengths=lengths)
#
#     log_likelihoods = list(model.monitor_.history)
#     converged_at = len(log_likelihoods) - 1
#
#     return model.startprob_, model.transmat_, model.emissionprob_, converged_at, log_likelihoods

def train_hmm_with_hmmlearn(
    obs_seqs,
    N,
    M,
    A_init,
    B_init,
    pi_init,
    n_iter=1000,
    tol=1e-6,
    verbose=True,
):

    lengths = [len(s) for s in obs_seqs]

    flat_obs = np.concatenate(obs_seqs).reshape(-1, 1)

    model = hmm.CategoricalHMM(
        n_components=N,
        n_features=M,
        n_iter=n_iter,
        tol=tol,
        init_params="",
        params="ste",
        verbose=verbose,
    )

    model.startprob_ = pi_init.copy()
    model.transmat_ = A_init.copy()
    model.emissionprob_ = B_init.copy()

    model.fit(flat_obs, lengths)

    return (
        model.startprob_,
        model.transmat_,
        model.emissionprob_,
        len(model.monitor_.history),
        list(model.monitor_.history),
    )

# def train_hmm_with_hmmlearn(obs_seq, N, M, A_init, B_init, pi_init, n_iter=1000, tol=1e-5, verbose=True):
#     flat_obs = np.asarray(obs_seq, dtype=int).reshape(-1, 1)
#     lengths = [len(flat_obs)]  # one big sequence, no row boundaries anymore
#
#     model = hmm.CategoricalHMM(
#         n_components=N,
#         n_features=M,
#         n_iter=n_iter,
#         tol=tol,
#         init_params="",
#         params="ste",
#         verbose=verbose,
#     )
#     model.startprob_ = pi_init.copy()
#     model.transmat_ = A_init.copy()
#     model.emissionprob_ = B_init.copy()
#
#     model.fit(flat_obs, lengths=lengths)
#
#     log_likelihoods = list(model.monitor_.history)
#     converged_at = len(log_likelihoods) - 1
#
#     return model.startprob_, model.transmat_, model.emissionprob_, converged_at, log_likelihoods

def build_decoder(pi, A, B):
    model = hmm.CategoricalHMM(n_components=A.shape[0], n_features=B.shape[1], init_params="" )
    model.startprob_ = pi
    model.transmat_ = A
    model.emissionprob_ = B
    return model

def hmmlearn_viterbi(model, obs_seq):
    obs_2d = np.asarray(obs_seq).reshape(-1, 1)
    _, states = model.decode(obs_2d, algorithm="viterbi")
    return states

# def compute_table3_accuracy(pi, A, B, observation_sequences, true_state_sequences, k):
#     model = build_decoder(pi, A, B)
#     n_correct, N_total = 0, 0
#     for obs_seq, true_states in zip(observation_sequences, true_state_sequences):
#         if len(obs_seq) < k:
#             continue
#         pred_k = hmmlearn_viterbi(model, obs_seq)
#         if np.array_equal(pred_k, true_states):
#             n_correct += 1
#         N_total += 1
#     accuracy = n_correct / N_total if N_total > 0 else 0.0
#     return accuracy, n_correct, N_total

def compute_table3_accuracy(pi, A, B, observation_sequences, true_state_sequences,  k):
    model = build_decoder(pi, A, B)

    correct = 0
    total = 0
    for obs_seq, true_states in zip(observation_sequences, true_state_sequences):

        if len(obs_seq) < k:
            continue

        pred_states = hmmlearn_viterbi( model,  obs_seq[:k]  )

        if np.array_equal( pred_states,true_states[:k] ):
            correct += 1

        total += 1

    accuracy = correct / total if total else 0

    return accuracy, correct, total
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

def load_training_scenarios(csv_path, obs_mapping):
    df = pd.read_csv(csv_path)
    df.columns = [c.strip() for c in df.columns]
    scenarios = []
    for _, row in df.iterrows():
        obs = []
        for c in OBS_COLS:
            if c not in df.columns:
                continue
            if pd.isna(row[c]):
                continue
            alert = str(row[c]).strip()
            if alert in obs_mapping:
                obs.append(obs_mapping[alert])
        if len(obs):
            scenarios.append(np.array(obs, dtype=int))
    return scenarios

# def load_training_scenarios(csv_path, obs_mapping):
#     df = pd.read_csv(csv_path)
#     df.columns = [c.strip() for c in df.columns]
#
#     scenarios = []
#     for _, row in df.iterrows():
#         obs = []
#         for c in OBS_COLS:
#             if c not in df.columns or pd.isna(row[c]):
#                 continue
#             a = str(row[c]).strip()
#             if a in obs_mapping:
#                 obs.append(obs_mapping[a])
#         if obs:
#             scenarios.append(np.array(obs, dtype=int))
#
#     return scenarios

# def load_training_scenarios(csv_path, obs_mapping):
#     df = pd.read_csv(csv_path)
#     df.columns = [c.strip() for c in df.columns]
#
#     scenarios = []
#     for _, row in df.iterrows():
#         for c in OBS_COLS:
#             if c not in df.columns or pd.isna(row[c]):
#                 continue
#             a = str(row[c]).strip()
#             if a in obs_mapping:
#                 scenarios.append(obs_mapping[a])
#
#     return np.array(scenarios, dtype=int)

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

def floor_and_normalize(mat, floor=0.00001):
    mat = np.maximum(mat, floor)
    if mat.ndim == 1:
        return mat / mat.sum()
    return mat / mat.sum(axis=1, keepdims=True)

def main():
    print("\nLoading Training Data...")
    train_scenarios = load_training_scenarios(TRAIN_CSV, observation_mapping)
    print(f"Loaded training scenarios")

    print("\nInitializing HMM parameters...")
    A_init, B_init, pi_init = get_initial_hmm_params()

    print("\nTraining Started ...")
    pi_t, A_t, B_t, converged_at, log_likelihoods = train_hmm_with_hmmlearn(
        train_scenarios, N=N_STATES, M=N_OBS,
        A_init=A_init, B_init=B_init, pi_init=pi_init,
        n_iter=1000, tol=1e-6, verbose=True,
    )

    pi_t = floor_and_normalize(pi_t)
    A_t = floor_and_normalize(A_t)
    B_t = floor_and_normalize(B_t)


    # pi_t, A_t, B_t = get_trained_hmm_param()

    print(f"\nConverged at iteration : {converged_at}")
    print(f"\nFinal A =\n{A_t}")
    print(f"\nFinal B =\n{B_t}")
    print(f"\nFinal Pi = {pi_t}")

    print(f"\nLoading test scenarios ...")
    test_obs_seqs, true_state_seqs = load_test_scenario(TEST_CSV, observation_mapping, state_map)

    print("\nTable 3:")
    for k in [2, 3, 4, 5]:
        acc, n, N = compute_table3_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\nTable 4:")
    for k in [2, 3, 4]:
        t1, t2, total = table4_next_step_accuracy(pi_t, A_t, B_t, test_obs_seqs, true_state_seqs, k)
        print(f"  k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

if __name__ == "__main__":
    main()