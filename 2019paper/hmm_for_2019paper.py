"""
Discrete Hidden Markov Model for APT (Advanced Persistent Threat) kill-chain
alert sequences.

Pipeline
--------
1. Load old_apt.csv and build one *observation sequence* per infected host,
   ordered by timestamp (alert_type -> OBS_MAP, alert_type -> STATE_MAP).
2. nc_alert rows have no `infected_host` value in the raw data (their src
   fields are also blank). They are temporally adjacent to a host's other
   alerts, so each nc_alert is attached to the most recently seen host
   (forward-fill by timestamp). This is the only imputation needed.
3. Split the resulting per-host sequences 50/50 into train/test.
4. Because both the observation AND the state at every alert are known
   (STATE_MAP gives a deterministic state per alert_type), parameter
   estimation is *supervised* (counting), exactly like the reference
   script provided -- this is the maximum-likelihood estimator for an HMM
   when the hidden path is fully observed, and is far more reliable than
   Baum-Welch for a dataset of this size.
5. Evaluate the trained model on the held-out test sequences with:
     - Viterbi decoding -> per-state accuracy against the ground-truth
       state path (ground truth comes from STATE_MAP, not from the model)
     - Forward algorithm -> average per-symbol log-likelihood, used as a
       generic goodness-of-fit / perplexity measure.
"""

import csv
import numpy as np
from collections import defaultdict

# --------------------------------------------------------------------------
# 1. Maps (as supplied)
# --------------------------------------------------------------------------
OBS_MAP = {
    'disguised_exe_alert': 0,
    'hash_alert': 1,
    'domain_alert': 2,
    'ip_alert': 3,
    'ssl_alert': 4,
    'domain_flux_alert': 5,
    'brute_force_alert': 6,
    'pass_hash_alert': 7,
    'scan_alert': 8,
    'tor_alert': 9,
    'nc_alert': 10,
}

STATE_MAP = {
    'disguised_exe_alert': 0,
    'hash_alert': 0,
    'domain_alert': 0,
    'ip_alert': 1,
    'ssl_alert': 1,
    'domain_flux_alert': 1,
    'brute_force_alert': 2,
    'pass_hash_alert': 2,
    'scan_alert': 3,
    'tor_alert': 4,
    'nc_alert': 5,
}

INV_OBS = {v: k for k, v in OBS_MAP.items()}
INV_STATE = {
    0: "Initial(dis/hash/dom)",
    1: "Recon(ip/ssl/dflux)",
    2: "LateralMov(bf/ph)",
    3: "Scan/Collect",
    4: "Exfil(tor)",
    5: "NC(nc)",
}

N = 6   # number of hidden states
M = 11  # number of observation symbols
EPSILON = 1e-5
RNG_SEED = 42

CSV_PATH = "apt.csv"


# --------------------------------------------------------------------------
# 2. Build per-host sequences from the raw alert log
# --------------------------------------------------------------------------
def load_sequences(path):
    rows = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append(r)

    # Sort the whole log chronologically so forward-fill of the missing
    # infected_host (nc_alert rows) is well defined.
    rows.sort(key=lambda r: int(r["timestamp"]))

    last_host = None
    for r in rows:
        host = r["infected_host"].strip()
        if host:
            last_host = host
        else:
            # nc_alert rows: attach to the most recently seen host
            r["infected_host"] = last_host

    # Group into per-host sequences, in chronological order
    by_host = defaultdict(list)
    for r in rows:
        host = r["infected_host"]
        if host is None:
            continue  # nc_alert appearing before any host was seen
        alert = r["alert_type"].strip()
        by_host[host].append((int(r["timestamp"]), alert))

    sequences = []
    for host, events in by_host.items():
        events.sort(key=lambda e: e[0])
        obs_seq = [OBS_MAP[a] for _, a in events]
        state_seq = [STATE_MAP[a] for _, a in events]
        if len(obs_seq) >= 1:
            sequences.append((obs_seq, state_seq, host))
    return sequences


# --------------------------------------------------------------------------
# 3. Supervised HMM parameter estimation (counting), matching the logic of
#    the reference script but operating on per-host sequences with
#    weight = 1 each (no duplicate/count column in this dataset).
# --------------------------------------------------------------------------
def estimate_hmm(sequences):
    pi_num = np.zeros(N)
    A_num = np.zeros((N, N))
    A_den = np.zeros(N)
    B_num = np.zeros((N, M))
    B_den = np.zeros(N)

    for obs_seq, state_seq, _ in sequences:
        T = len(obs_seq)
        pi_num[state_seq[0]] += 1.0
        for t in range(T - 1):
            i, j = state_seq[t], state_seq[t + 1]
            A_num[i][j] += 1.0
            A_den[i] += 1.0
        for t in range(T):
            j, obs = state_seq[t], obs_seq[t]
            B_num[j][obs] += 1.0
            B_den[j] += 1.0

    W = len(sequences)
    pi = pi_num / W

    A = np.zeros((N, N))
    for i in range(N):
        if A_den[i] > 0:
            A[i] = A_num[i] / A_den[i]

    B = np.zeros((N, M))
    for j in range(N):
        if B_den[j] > 0:
            B[j] = B_num[j] / B_den[j]

    # States 4 (Exfil/tor) and 5 (NC/nc) are terminal steps of the kill
    # chain in this dataset; if a sequence happens to continue past them
    # in the training data we still force them to loop/reset to state 0,
    # exactly as in the reference script, to keep the chain well-formed.
    A[4] = np.zeros(N); A[4][0] = 1.0
    A[5] = np.zeros(N); A[5][0] = 1.0

    pi[pi < EPSILON] = EPSILON
    pi /= pi.sum()
    for i in range(N):
        A[i][A[i] < EPSILON] = EPSILON
        A[i] /= A[i].sum()
    for j in range(N):
        B[j][B[j] < EPSILON] = EPSILON
        B[j] /= B[j].sum()

    return pi, A, B


# --------------------------------------------------------------------------
# 4. Scaled forward-backward (no log anywhere), Baum-Welch re-estimation,
#    and Viterbi decoding (also kept log-free, using per-step rescaling).
# --------------------------------------------------------------------------
def forward_backward_scaled(obs_seq, pi, A, B):
    """Rabiner-style scaled forward-backward. All quantities stay in plain
    probability space (no logs); a per-timestep scaling factor c_t keeps
    the numbers from underflowing on long sequences."""
    T = len(obs_seq)
    alpha_hat = np.zeros((T, N))
    beta_hat = np.zeros((T, N))
    c = np.zeros(T)

    # forward pass
    alpha_hat[0] = pi * B[:, obs_seq[0]]
    c[0] = alpha_hat[0].sum()
    alpha_hat[0] /= c[0]
    for t in range(1, T):
        alpha_hat[t] = (alpha_hat[t - 1] @ A) * B[:, obs_seq[t]]
        c[t] = alpha_hat[t].sum()
        alpha_hat[t] /= c[t]

    # backward pass (scaled with the SAME c_t as the forward pass)
    beta_hat[T - 1] = 1.0
    for t in range(T - 2, -1, -1):
        beta_hat[t] = (A @ (B[:, obs_seq[t + 1]] * beta_hat[t + 1])) / c[t + 1]

    seq_likelihood = np.prod(c)  # product of scaling factors = P(O | model)
    return alpha_hat, beta_hat, c, seq_likelihood


def baum_welch(sequences, pi, A, B, n_iter=20, tol=1e-6, verbose=True):
    """Re-estimate pi, A, B by EM (Baum-Welch) over MULTIPLE training
    sequences, starting from the supervised-counting estimates. Pure
    probability space throughout -- no np.log calls."""
    pi = pi.copy()
    A = A.copy()
    B = B.copy()

    prev_total_lik = None
    for it in range(1, n_iter + 1):
        pi_num = np.zeros(N)
        A_num = np.zeros((N, N))
        A_den = np.zeros(N)
        B_num = np.zeros((N, M))
        B_den = np.zeros(N)
        geo_mean_lik = 1.0  # running geometric mean of P(O|model) across sequences

        for n_seen, (obs_seq, _, _) in enumerate(sequences, start=1):
            T = len(obs_seq)
            alpha_hat, beta_hat, c, seq_lik = forward_backward_scaled(obs_seq, pi, A, B)
            # incremental geometric mean: avoids multiplying ~500 small
            # numbers together (which underflows to 0.0) without ever
            # calling log -- just fractional powers.
            geo_mean_lik = geo_mean_lik ** ((n_seen - 1) / n_seen) * seq_lik ** (1.0 / n_seen)

            # gamma_t(i) = P(state_t = i | O, model)  -- scaling cancels out
            gamma = alpha_hat * beta_hat  # already normalized: rows sum to 1

            pi_num += gamma[0]

            # xi_t(i,j) = P(state_t=i, state_{t+1}=j | O, model)
            for t in range(T - 1):
                xi_t = np.outer(alpha_hat[t], B[:, obs_seq[t + 1]] * beta_hat[t + 1]) * A
                xi_t /= c[t + 1]  # matches the beta_hat scaling above
                A_num += xi_t
                A_den += gamma[t]

            for t in range(T):
                B_num[:, obs_seq[t]] += gamma[t]
                B_den += gamma[t]

        # M-step
        W = len(sequences)
        new_pi = pi_num / W
        new_A = np.zeros((N, N))
        for i in range(N):
            if A_den[i] > 0:
                new_A[i] = A_num[i] / A_den[i]
        new_B = np.zeros((N, M))
        for j in range(N):
            if B_den[j] > 0:
                new_B[j] = B_num[j] / B_den[j]

        # any entry at or below epsilon -> floor to epsilon, then renormalize
        # each row. (EM can produce tiny-but-nonzero values like 1e-7 that
        # are not caught by an exact ==0 check, so we floor on a threshold.)
        new_pi[new_pi < EPSILON] = EPSILON
        new_pi /= new_pi.sum()
        for i in range(N):
            new_A[i][new_A[i] < EPSILON] = EPSILON
            new_A[i] /= new_A[i].sum()
        for j in range(N):
            new_B[j][new_B[j] < EPSILON] = EPSILON
            new_B[j] /= new_B[j].sum()

        pi, A, B = new_pi, new_A, new_B

        if verbose:
            print(f"  iter {it:2d}:  geometric-mean P(O|model) per sequence "
                  f"= {geo_mean_lik:.6e}")

        if prev_total_lik is not None and prev_total_lik > 0:
            rel_change = abs(geo_mean_lik - prev_total_lik) / prev_total_lik
            if rel_change < tol:
                if verbose:
                    print(f"  converged at iter {it} (relative change {rel_change:.2e})")
                break
        prev_total_lik = geo_mean_lik

    return pi, A, B


def sequence_likelihood(obs_seq, pi, A, B):
    """P(O | model), plain probability space (product of scaling factors)."""
    _, _, _, lik = forward_backward_scaled(obs_seq, pi, A, B)
    return lik


def viterbi(obs_seq, pi, A, B):
    """Viterbi decoding kept entirely in probability space: rescaling delta
    by its own sum at every timestep prevents underflow without ever
    calling log (rescaling by a positive constant doesn't change which
    state wins the argmax)."""
    T = len(obs_seq)
    delta = np.zeros((T, N))
    psi = np.zeros((T, N), dtype=int)

    delta[0] = pi * B[:, obs_seq[0]]
    delta[0] /= delta[0].sum()
    for t in range(1, T):
        for j in range(N):
            scores = delta[t - 1] * A[:, j]
            psi[t, j] = np.argmax(scores)
            delta[t, j] = scores[psi[t, j]] * B[j, obs_seq[t]]
        delta[t] /= delta[t].sum()

    path = np.zeros(T, dtype=int)
    path[T - 1] = np.argmax(delta[T - 1])
    for t in range(T - 2, -1, -1):
        path[t] = psi[t + 1, path[t + 1]]
    return path


# --------------------------------------------------------------------------
# 5. Printing helpers
# --------------------------------------------------------------------------
def print_pi(pi):
    print("\n=== pi - Initial State Distribution ===")
    for i in range(N):
        print(f"  S{i} {INV_STATE[i]:<22s} {pi[i]:.6f}")
    print(f"Sum = {pi.sum():.6f}")


def print_A(A):
    print("\n=== A - Transition Matrix ===")
    header = "        " + "  ".join(f"S{j}      " for j in range(N))
    print(header)
    for i in range(N):
        row = "  ".join(f"{A[i][j]:.6f}" if A[i][j] >= 0.0001 else f"{A[i][j]:.2e}" for j in range(N))
        print(f"S{i} [ {row} ]  sum={A[i].sum():.5f}")


def print_B(B):
    print("\n=== B - Emission Matrix ===")
    header = "        " + "  ".join(f"o{k:02d}    " for k in range(M))
    print(header)
    for j in range(N):
        row = "  ".join(f"{B[j][k]:.6f}" if B[j][k] >= 0.0001 else f"{B[j][k]:.2e}" for k in range(M))
        print(f"S{j} [ {row} ]  sum={B[j].sum():.5f}")


# --------------------------------------------------------------------------
# 6. Main
# --------------------------------------------------------------------------
def main():
    sequences = load_sequences(CSV_PATH)
    print(f"Built {len(sequences)} per-host sequences from {CSV_PATH}")
    lengths = [len(s[0]) for s in sequences]
    print(f"  length min/mean/max = {min(lengths)}/{np.mean(lengths):.2f}/{max(lengths)}")

    rng = np.random.default_rng(RNG_SEED)
    idx = np.arange(len(sequences))
    rng.shuffle(idx)
    split = len(idx) // 2
    train_idx, test_idx = idx[:split], idx[split:]
    train = [sequences[i] for i in train_idx]
    test = [sequences[i] for i in test_idx]
    print(f"Train sequences: {len(train)}   Test sequences: {len(test)}")

    # ---- Step 1: initial parameters via supervised counting (your script) ----
    pi_init, A_init, B_init = estimate_hmm(train)
    print("\n############ INITIAL PARAMETERS (supervised counting) ############")
    print_pi(pi_init)
    print_A(A_init)
    print_B(B_init)

    print("\n=== Sanity Checks (initial) ===")
    print(f"  pi sums to 1 : {np.isclose(pi_init.sum(), 1.0)}")
    print(f"  A rows sum=1 : {np.all(np.isclose(A_init.sum(axis=1), 1.0))}")
    print(f"  B rows sum=1 : {np.all(np.isclose(B_init.sum(axis=1), 1.0))}")

    # ---- Step 2: Baum-Welch (EM) re-estimation starting from those params ----
    print("\n############ BAUM-WELCH RE-ESTIMATION ############")
    pi, A, B = baum_welch(train, pi_init, A_init, B_init, n_iter=30, tol=1e-7)

    print("\n############ OPTIMIZED PARAMETERS (after Baum-Welch) ############")
    print_pi(pi)
    print_A(A)
    print_B(B)

    print("\n=== Sanity Checks (optimized) ===")
    print(f"  pi sums to 1 : {np.isclose(pi.sum(), 1.0)}")
    print(f"  A rows sum=1 : {np.all(np.isclose(A.sum(axis=1), 1.0))}")
    print(f"  B rows sum=1 : {np.all(np.isclose(B.sum(axis=1), 1.0))}")

    # ---- Evaluate the optimized model on the held-out test set ----
    total_symbols = 0
    total_correct = 0
    per_state_correct = np.zeros(N)
    per_state_total = np.zeros(N)
    confusion = np.zeros((N, N), dtype=int)  # rows=true, cols=predicted
    seq_likelihoods = []

    for obs_seq, state_seq, host in test:
        pred_path = viterbi(obs_seq, pi, A, B)
        seq_likelihoods.append(sequence_likelihood(obs_seq, pi, A, B))
        for true_s, pred_s in zip(state_seq, pred_path):
            total_symbols += 1
            per_state_total[true_s] += 1
            confusion[true_s, pred_s] += 1
            if true_s == pred_s:
                total_correct += 1
                per_state_correct[true_s] += 1

    print("\n=== Test-set Evaluation (optimized model) ===")
    print(f"  Sequences evaluated     : {len(test)}")
    print(f"  Total alert/state pairs : {total_symbols}")
    print(f"  Viterbi state accuracy  : {total_correct/total_symbols:.4f} "
          f"({total_correct}/{total_symbols})")
    print(f"  Mean P(O|model) per seq : {np.mean(seq_likelihoods):.6e}")
    print(f"  Median P(O|model)/seq   : {np.median(seq_likelihoods):.6e}")

    print("\n  Per-state recall (Viterbi):")
    for s in range(N):
        if per_state_total[s] > 0:
            acc = per_state_correct[s] / per_state_total[s]
            print(f"    S{s} {INV_STATE[s]:<22s} {acc:.4f} "
                  f"({int(per_state_correct[s])}/{int(per_state_total[s])})")

    print("\n  Confusion matrix (rows=true state, cols=predicted state):")
    header = "        " + "  ".join(f"S{j}" for j in range(N))
    print(header)
    for i in range(N):
        row = "  ".join(f"{confusion[i][j]:3d}" for j in range(N))
        print(f"S{i}  [ {row} ]")

    return pi_init, A_init, B_init, pi, A, B, train, test


if __name__ == "__main__":
    main()