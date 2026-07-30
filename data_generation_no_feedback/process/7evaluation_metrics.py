import numpy as np
import pandas as pd
from collections import Counter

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
STATE_NAMES = {
    0: "S0 Initial Access",
    1: "S1 Establish Foothold",
    2: "S2 Covering Tracks",
    3: "S3 Privilege Escalation",
    4: "S4 Lateral Movement",
    5: "S5 Data Collection",
    6: "S6 Data Exfiltration",
    7: "S7 Non-Complete",
}
N_STATES = 8
N_OBS    = 17

TABLE3_K = [2, 3, 4, 5, 6, 7]
TABLE4_K = [2, 3, 4, 5, 6]

def load_wide(path):
    df = pd.read_csv(path)
    df.columns = [c.strip() for c in df.columns]
    obs_seqs, state_seqs = [], []
    for _, row in df.iterrows():
        alerts = [str(row[c]).strip() for c in OBS_COLS
                  if c in df.columns and pd.notna(row[c])]
        obs    = [observation_mapping[a] for a in alerts if a in observation_mapping]
        states = [state_map[a]           for a in alerts if a in state_map]
        obs_seqs.append(np.array(obs,    dtype=int))
        state_seqs.append(np.array(states, dtype=int))
    return obs_seqs, state_seqs

def get_initial_hmm_params():
    pi = np.array([0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093])

    A = np.array([
        [0.0094, 0.4228, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5206],
        [0.0094, 0.0094, 0.6055, 0.0094, 0.0094, 0.0094, 0.0094, 0.3379],
        [0.0094, 0.0094, 0.0094, 0.2798, 0.0094, 0.0094, 0.0094, 0.6636],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.3476, 0.0094, 0.0094, 0.5958],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3866, 0.0094, 0.5568],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3455, 0.5979],
        [0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093],
        [0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093]
    ])

    B = np.array([
        [0.0894, 0.4003, 0.3875, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.4684, 0.4011, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087],
        [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.3589, 0.2625, 0.2558, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4607, 0.4089, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4450, 0.4246, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4143, 0.4553, 0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4164, 0.4532, 0.0087],
        [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.8621]
    ])

    # normalise rows to fix minor rounding drift in hardcoded values
    A  /= A.sum(axis=1, keepdims=True)
    B  /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()
    return A, B, pi

def viterbi(pi, A, B, obs_seq):
    N = A.shape[0]; T = len(obs_seq)
    delta = np.zeros((T, N))
    psi   = np.zeros((T, N), dtype=int)
    delta[0] = pi * B[:, obs_seq[0]]
    for t in range(1, T):
        for j in range(N):
            scores = delta[t-1] * A[:, j]
            psi[t, j]   = np.argmax(scores)
            delta[t, j] = scores[psi[t, j]] * B[j, obs_seq[t]]
    states = np.zeros(T, dtype=int)
    states[T-1] = np.argmax(delta[T-1])
    for t in range(T-2, -1, -1):
        states[t] = psi[t+1, states[t+1]]
    return states

def compute_table3_accuracy(pi, A, B, obs_seqs, state_seqs, k):
    n_correct, N_total = 0, 0
    for obs_seq, true_states in zip(obs_seqs, state_seqs):
        if len(obs_seq) < k:
            continue
        pred_k = viterbi(pi, A, B, obs_seq[:k])
        if np.array_equal(pred_k, true_states[:k]):
            n_correct += 1
        N_total += 1
    return (n_correct / N_total if N_total else 0.0), n_correct, N_total

def stage_level_accuracy(pi, A, B, obs_seqs, state_seqs):
    all_true, all_pred = [], []
    for obs_seq, true_states in zip(obs_seqs, state_seqs):
        pred = viterbi(pi, A, B, obs_seq)
        all_true.extend(true_states.tolist())
        all_pred.extend(pred.tolist())

    all_true = np.array(all_true)
    all_pred = np.array(all_pred)
    overall_acc = np.mean(all_true == all_pred)

    print("=" * 60)
    print("STAGE-LEVEL (TOKEN-LEVEL) ACCURACY")
    print("=" * 60)
    print(f"Total individual stages evaluated : {len(all_true)}")
    print(f"Overall stage-level accuracy      : {overall_acc*100:.2f}%")
    print()
    print(f"{'Stage':<30} {'Total':>6} {'Correct':>8} {'Accuracy':>10}")
    print("-" * 60)
    for s in range(N_STATES):
        mask    = (all_true == s)
        total   = mask.sum()
        correct = (all_pred[mask] == s).sum()
        acc     = correct / total if total > 0 else 0.0
        print(f"{STATE_NAMES[s]:<30} {total:>6} {correct:>8} {acc*100:>9.2f}%")

    return all_true, all_pred

def algorithm3_next_step(pi, A, B, obs_seq):
    N = A.shape[0]
    alpha = pi * B[:, obs_seq[0]]
    for o_t in obs_seq[1:]:
        alpha = np.array([np.sum(alpha * A[:, j]) * B[j, o_t] for j in range(N)])
    next_probs = np.array([np.sum(alpha * A[:, j]) for j in range(N)])
    sorted_idx = np.argsort(-next_probs)
    return next_probs, int(sorted_idx[0]), sorted_idx[:2]

def table4_next_step_accuracy(pi, A, B, obs_seqs, state_seqs, k):
    top1_correct, top2_correct, total = 0, 0, 0
    for obs_seq, true_states in zip(obs_seqs, state_seqs):
        if len(obs_seq) <= k: continue
        _, top1, top2 = algorithm3_next_step(pi, A, B, obs_seq[:k])
        true_next = true_states[k]
        if top1 == true_next:   top1_correct += 1
        if true_next in top2:   top2_correct += 1
        total += 1
    return (top1_correct/total if total else 0.0), \
           (top2_correct/total if total else 0.0), total

def build_baseline(train_obs_seqs, train_state_seqs):
    baseline = {}
    for k in TABLE4_K:
        counter = Counter()
        for obs_seq, true_states in zip(train_obs_seqs, train_state_seqs):
            if len(true_states) > k:
                counter[true_states[k]] += 1
        if not counter:
            continue
        most_common_stage, count = counter.most_common(1)[0]
        baseline[k] = {
            "always_predict": most_common_stage,
            "name": STATE_NAMES[most_common_stage],
            "seen_in_train": count,
            "total_in_train": sum(counter.values()),
            "counter": counter,
        }
    return baseline

def evaluate_baseline(baseline, test_obs_seqs, test_state_seqs):
    print("=" * 60)
    print("BASELINE: ALWAYS PREDICT MOST COMMON NEXT STAGE")
    print("=" * 60)
    print("(no HMM -- just always guess the most frequent next stage)\n")

    results = {}
    for k in TABLE4_K:
        if k not in baseline:
            continue
        always_predict = baseline[k]["always_predict"]
        total_train    = baseline[k]["total_in_train"]
        print(f"k={k}: most common next stage in training ="
              f" '{STATE_NAMES[always_predict]}'")
        for stage, cnt in sorted(baseline[k]["counter"].items(),
                                  key=lambda x: -x[1]):
            print(f"       {STATE_NAMES[stage]:<30} {cnt:>4}/{total_train}"
                  f"  ({cnt/total_train*100:.1f}%)")

        correct = total = 0
        for obs_seq, true_states in zip(test_obs_seqs, test_state_seqs):
            if len(true_states) > k:
                if true_states[k] == always_predict:
                    correct += 1
                total += 1

        acc = correct / total if total > 0 else 0.0
        results[k] = acc
        print(f"       Baseline accuracy on test: {correct}/{total}"
              f" = {acc*100:.2f}%\n")

    return results

def comparison_table(baseline_results, hmm_t4_results):
    random_pct = 100.0 / N_STATES   # 1/8 = 12.5%
    print("=" * 70)
    print("COMPARISON: Random vs Baseline vs HMM (Table 4)")
    print("=" * 70)
    print(f"{'k':<5} {'Random (1/8)':<15} {'Baseline':<15} "
          f"{'HMM top-1':<15} {'HMM top-2'}")
    print("-" * 70)
    for k in TABLE4_K:
        base_acc   = baseline_results.get(k, 0.0) * 100
        hmm1, hmm2 = hmm_t4_results.get(k, (0.0, 0.0))
        print(f"{k:<5} {random_pct:<15.2f} {base_acc:<15.2f}"
              f" {hmm1*100:<15.2f} {hmm2*100:.2f}")
    print()
    print(f"Random   = always guess randomly among {N_STATES} stages"
          f" ({random_pct:.2f}%)")
    print("Baseline = always guess the most common next stage from training")
    print("HMM      = your model (Algorithm 3 / forward algorithm)")

if __name__ == "__main__":
    TRAIN_CSV = "data/test_expanded.csv"
    TEST_CSV  = "data/train_expanded.csv"

    print("\nLoading data...")
    train_obs, train_states = load_wide(TRAIN_CSV)
    test_obs,  test_states  = load_wide(TEST_CSV)
    print(f"Train: {len(train_obs)} sequences  |  "
          f"Test: {len(test_obs)} sequences\n")

    A, B, pi = get_initial_hmm_params()

    # Table 3
    print("=" * 60)
    print("TABLE 3: Most Likely Stage Sequence Accuracy")
    print("=" * 60)
    print(f"{'k':<5} {'Accuracy':<12} {'Correct':<10} {'Total'}")
    print("-" * 40)
    for k in TABLE3_K:
        acc, n, N = compute_table3_accuracy(pi, A, B, test_obs, test_states, k)
        print(f"{k:<5} {acc*100:<12.2f} {n:<10} {N}")
    print()

    # Stage-level accuracy
    all_true, all_pred = stage_level_accuracy(pi, A, B, test_obs, test_states)
    print()

    # Table 4
    print("=" * 60)
    print("TABLE 4: Next Stage Prediction Accuracy")
    print("=" * 60)
    print(f"{'k':<5} {'Top-1':<12} {'Top-2':<12} {'N'}")
    print("-" * 40)
    hmm_t4 = {}
    for k in TABLE4_K:
        t1, t2, total = table4_next_step_accuracy(pi, A, B, test_obs, test_states, k)
        hmm_t4[k] = (t1, t2)
        print(f"{k:<5} {t1*100:<12.2f} {t2*100:<12.2f} {total}")
    print()

    # Baseline
    baseline = build_baseline(train_obs, train_states)
    baseline_results = evaluate_baseline(baseline, test_obs, test_states)

    # Comparison
    comparison_table(baseline_results, hmm_t4)