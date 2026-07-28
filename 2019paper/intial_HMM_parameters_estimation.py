import csv
import numpy as np

DATASET = "train_expanded.csv"
# DATASET = "verify/train_apt.csv"

OBS_MAP = {
    'disguised_exe_alert': "o1", 'hash_alert': "o2",  'domain_alert': "o3", 'ip_alert': "o4", 'ssl_alert': "o5",  'domain_flux_alert': "o6",
    'brute_force_alert': "o7",    'pass_hash_alert': "o8", 'scan_alert': "o9", 'tor_alert': "o10", 'nc_alert': "o11",
}

STATE_MAP = {
    'disguised_exe_alert': "S1", 'hash_alert': "S1", 'domain_alert': "S1",
    'ip_alert': "S2", 'ssl_alert': "S2",'domain_flux_alert': "S2",
    'brute_force_alert': "S3",    'pass_hash_alert': "S3",
    'scan_alert': "S4",
    'tor_alert': "S5",
    'nc_alert': "S6",
}
STATE_INDEX = {"S1": 0,"S2": 1,"S3": 2,"S4": 3,"S5": 4,"S6": 5}
OBS_INDEX = {"o1": 0,"o2": 1,"o3": 2,"o4": 3,"o5": 4,"o6": 5,"o7": 6,"o8": 7,"o9": 8,"o10": 9,"o11": 10}

N       = 6
M       = 11
EPSILON = 1e-2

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
            # weight = int(row["count"])
            weight = 1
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

        i0 = STATE_INDEX[state_seq[0]]
        pi_num[i0] += w

        for t in range(T - 1):
            i = STATE_INDEX[state_seq[t]]
            j = STATE_INDEX[state_seq[t + 1]]
            A_num[i, j] += w
            A_den[i] += w

        for t in range(T):
            j = STATE_INDEX[state_seq[t]]
            obs = OBS_INDEX[obs_seq[t]]
            B_num[j, obs] += w
            B_den[j] += w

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

def print_pi(pi):
    print("\nInitial Pi=")
    row = " ".join(f"{pi[i]:.4f}" for i in range(N))
    print(f"[ {row} ]")

def print_A(A):
    print("\nInitial A=")
    for i in range(N):
        row = "  ".join(f"{A[i][j]:.4f}" for j in range(N))
        print(f"[ {row} ]")

def print_B(B):
    print("\nInitial B")
    for j in range(N):
        row = "  ".join(f"{B[j][k]:.4f}" for k in range(M))
        print(f"[ {row} ]")

if __name__ == "__main__":
    data = load_dataset(DATASET)
    pi, A, B, W = estimate_hmm(data)
    print_pi(pi)
    print_A(A)
    print_B(B)
