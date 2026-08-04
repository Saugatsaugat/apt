import numpy as np
from collections import Counter, defaultdict

def build_lookup_baseline(train_obs_seqs, train_state_seqs):
    votes = defaultdict(Counter)
    for obs_seq, state_seq in zip(train_obs_seqs, train_state_seqs):
        for o, s in zip(obs_seq, state_seq):
            votes[o][s] += 1
    lookup = {o: counter.most_common(1)[0][0] for o, counter in votes.items()}
    return lookup

def baseline_predict(lookup, obs_seq, default_state=0):
    return np.array([lookup.get(o, default_state) for o in obs_seq])

def baseline_sequence_accuracy(lookup, test_obs_seqs, test_state_seqs, k):
    n_correct, N_total = 0, 0
    for obs_seq, true_states in zip(test_obs_seqs, test_state_seqs):
        if len(obs_seq) < k:
            continue
        pred = baseline_predict(lookup, obs_seq[:k])
        if np.array_equal(pred, true_states[:k]):
            n_correct += 1
        N_total += 1
    return (n_correct / N_total if N_total else 0.0), n_correct, N_total

def baseline_stage_accuracy(lookup, test_obs_seqs, test_state_seqs):
    all_true, all_pred = [], []
    for obs_seq, true_states in zip(test_obs_seqs, test_state_seqs):
        pred = baseline_predict(lookup, obs_seq)
        all_true.extend(true_states.tolist())
        all_pred.extend(pred.tolist())
    all_true, all_pred = np.array(all_true), np.array(all_pred)
    return np.mean(all_true == all_pred), all_true, all_pred