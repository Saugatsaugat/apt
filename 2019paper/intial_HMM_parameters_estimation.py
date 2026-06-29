import csv
import numpy as np

DATASET = "train.csv"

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

N       = 6
M       = 11
EPSILON = 1e-5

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
            weight = int(row["count"])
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

        i0 = state_seq[0]
        pi_num[i0] += w * 1.0

        for t in range(T - 1):
            i = state_seq[t]
            j = state_seq[t + 1]
            A_num[i][j] += w * 1.0
            A_den[i]    += w * 1.0

        for t in range(T):
            j = state_seq[t]
            obs = obs_seq[t]
            B_num[j][obs] += w * 1.0
            B_den[j] += w * 1.0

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

INV_OBS   = {v: k for k, v in OBS_MAP.items()}
INV_STATE = {0:"Initial(dis/hash/dom)", 1:"Recon(ip/ssl/dflux)",
             2:"LateralMov(bf/ph)",    3:"Scan/Collect",
             4:"Exfil(tor)",           5:"NC(nc)"}

def print_pi(pi):
    print("\n=== π — Initial State Distribution ===")
    for i in range(N):
        print(f" {pi[i]:.8f}")
    print(f"Sum = {pi.sum():.8f}")

def print_A(A):
    print("\n=== A — Transition Matrix ===")
    print("       " + "  ".join(f"  S{j}   " for j in range(N)))
    for i in range(N):
        row = "  ".join(f"{A[i][j]:.5f}" for j in range(N))
        print(f"S{i} [ {row} ]  Σ={A[i].sum():.5f}")

def print_B(B):
    print("\n=== B — Emission Matrix ===")
    print("       " + "  ".join(f" o{k:02d}    " for k in range(M)))
    for j in range(N):
        row = "  ".join(f"{B[j][k]:.5f}" for k in range(M))
        print(f"  S{j} [ {row} ]  Σ={B[j].sum():.5f}")


if __name__ == "__main__":

    data = load_dataset(DATASET)
    print(f"Loaded {len(data)} unique sequences, W = {sum(w for _,_,w in data)} total weight")

    pi, A, B, W = estimate_hmm(data)

    print_pi(pi)
    print_A(A)
    print_B(B)

    print("\n=== Sanity Checks ===")
    print(f"  π  sums to 1 : {np.isclose(pi.sum(), 1.0)}")
    print(f"  A rows sum=1 : {np.all(np.isclose(A.sum(axis=1), 1.0))}")
    print(f"  B rows sum=1 : {np.all(np.isclose(B.sum(axis=1), 1.0))}")
