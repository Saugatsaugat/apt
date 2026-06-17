from pathlib import Path
import numpy as np
import pandas as pd
from config.constants import FilePaths
from sklearn.model_selection import train_test_split

size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_no_feedback/dataset_9_Jun_2026_19_15"
TRAIN_CSV = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_train.csv"
TEST_CSV = FilePaths.FOLDER_PATH / current_folder_name / f"training_and_testing_{size}" / "apt_scenario_of_test.csv"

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

N_STATES = 8
N_OBS    = 17

def load_sequences(csv_path: Path, obs_mapping: dict,  st_map: dict) -> tuple[list[np.ndarray], list[np.ndarray]]:
    df   = pd.read_csv(csv_path)
    rows = df.apply(lambda r: r.dropna().tolist(), axis=1).tolist()

    obs_seqs   = []
    state_seqs = []

    for row in rows:
        obs    = [obs_mapping[a] for a in row if a in obs_mapping]
        states = [st_map[a]      for a in row if a in st_map]

        if len(obs) < 2:
            continue
        obs_seqs.append(np.array(obs,    dtype=int))
        state_seqs.append(np.array(states, dtype=int))

    return obs_seqs, state_seqs

def compute_initial_params(obs_seqs:   list[np.ndarray],
                            state_seqs: list[np.ndarray],
                            N: int,
                            M: int,
                            smooth: float = 1e-6
                            ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:

    pi_counts = np.full(N, smooth)

    for state_seq in state_seqs:
        start_state = state_seq[0]
        pi_counts[start_state] += 1.0

    pi = pi_counts / pi_counts.sum()

    A_counts = np.full((N, N), smooth)

    for state_seq in state_seqs:
        for t in range(len(state_seq) - 1):
            i = state_seq[t]
            j = state_seq[t + 1]
            A_counts[i, j] += 1.0

    A = A_counts / A_counts.sum(axis=1, keepdims=True)
    B_counts = np.full((N, M), smooth)

    for obs_seq, state_seq in zip(obs_seqs, state_seqs):
        for t in range(len(obs_seq)):
            j = state_seq[t]
            k = obs_seq[t]
            B_counts[j, k] += 1.0
    B = B_counts / B_counts.sum(axis=1, keepdims=True)
    return pi, A, B


def check_params(pi: np.ndarray,
                 A:  np.ndarray,
                 B:  np.ndarray,
                 tol: float = 1e-6):
    pi_sum = pi.sum()
    print(f"  π  sums to 1       : {pi_sum:.8f}  "
          f"{'PASS ✓' if abs(pi_sum - 1.0) < tol else 'FAIL ✗'}")

    a_row_sums = A.sum(axis=1)
    a_ok = np.all(np.abs(a_row_sums - 1.0) < tol)
    print(f"  A  rows sum to 1   : {a_row_sums.round(6)}  "
          f"{'PASS ✓' if a_ok else 'FAIL ✗'}")

    b_row_sums = B.sum(axis=1)
    b_ok = np.all(np.abs(b_row_sums - 1.0) < tol)
    print(f"  B  rows sum to 1   : {b_row_sums.round(6)}  "
          f"{'PASS ✓' if b_ok else 'FAIL ✗'}")

    print(f"  π  min value       : {pi.min():.2e}  "
          f"{'PASS ✓' if pi.min() > 0 else 'FAIL ✗'}")
    print(f"  A  min value       : {A.min():.2e}  "
          f"{'PASS ✓' if A.min() > 0 else 'FAIL ✗'}")
    print(f"  B  min value       : {B.min():.2e}  "
          f"{'PASS ✓' if B.min() > 0 else 'FAIL ✗'}")

STAGE_NAMES = [
    "Stage 0: Initial Access",
    "Stage 1: Establish Foothold",
    "Stage 2: Covering Tracks",
    "Stage 3: Privilege Escalation",
    "Stage 4: Lateral Movement",
    "Stage 5: Data Collection & Preparation",
    "Stage 6: Data Exfiltration",
    "Stage 7: Non-Complete",
]

OBS_NAMES = list(observation_mapping.keys())


def print_summary(pi, A, B,
                  obs_seqs, state_seqs):

    K = len(obs_seqs)
    lengths = [len(s) for s in obs_seqs]

    print(f"\n  Sequences loaded : {K}")
    print(f"  Length range     : min={min(lengths)}, "
          f"max={max(lengths)}, mean={np.mean(lengths):.1f}")

    print(f"\n  π (initial state distribution):")
    for i in range(len(pi)):
        bar = ' ' * int(pi[i] * 40)
        print(f"    {STAGE_NAMES[i]:35s}  {pi[i]:.6f}  {bar}")

    print(f"\n  A (transition matrix)  — row = from, col = to:")
    header = "           " + "".join(f"  S{j}" for j in range(A.shape[1]))
    print(header)
    for i in range(A.shape[0]):
        row_str = "  ".join(f"{A[i,j]:.3f}" for j in range(A.shape[1]))
        print(f"    S{i}  [{row_str}]")

    print(f"\n  B (emission matrix)  — row = state, col = observation symbol:")
    header = "        " + "".join(f"  O{k:02d}" for k in range(B.shape[1]))
    print(header)
    for j in range(B.shape[0]):
        row_str = "  ".join(f"{B[j, k]:.3f}" for k in range(B.shape[1]))
        print(f"    S{j}  [{row_str}]")

    print(f"\n  B (emission matrix)  — observation index legend:")
    for k, name in enumerate(OBS_NAMES):
        print(f"    O{k:02d}  {name}")

def main():
    print(f"\n[1] Loading training data: {TRAIN_CSV}")
    train_obs_seqs, train_state_seqs = load_sequences(
        TRAIN_CSV, observation_mapping, state_map
    )
    print("\n[2] Computing initial parameters via MLE + frequency averaging …")
    pi, A, B = compute_initial_params(
        train_obs_seqs, train_state_seqs,
        N=N_STATES, M=N_OBS,
        smooth=1e-6
    )
    check_params(pi, A, B)

    print_summary(pi, A, B, train_obs_seqs, train_state_seqs)

    print("\n[3] Raw arrays (pass directly to Baum-Welch after np.log()):")
    print(f"\n  pi = np.array({pi.tolist()})")
    print(f"\n  A  = np.array({A.tolist()})")
    print(f"\n  B  = np.array({B.tolist()})")

    log_pi = np.log(pi)
    log_A  = np.log(A)
    log_B  = np.log(B)

    print("\n[4] Log-domain parameters ready for Baum-Welch:")
    print(f"  log_pi shape : {log_pi.shape}")
    print(f"  log_A  shape : {log_A.shape}")
    print(f"  log_B  shape : {log_B.shape}")
    print(f"  Any -inf in log_pi : {np.any(np.isneginf(log_pi))}")
    print(f"  Any -inf in log_A  : {np.any(np.isneginf(log_A))}")
    print(f"  Any -inf in log_B  : {np.any(np.isneginf(log_B))}")

    return pi, A, B, log_pi, log_A, log_B


if __name__ == "__main__":
    main()