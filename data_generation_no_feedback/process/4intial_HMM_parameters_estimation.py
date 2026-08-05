import csv
import numpy as np

DATASET = "data/train_expanded.csv"

OBS_MAP = {
    'disguised_exe_alert': "o0", 'file_hash_alert': "o1",  'email_attachment_alert': "o2", 'backdoor_alert': "o3", 'powershell_exe_alert': "o4",  'log_tamper_alert': "o5",
    'lolbins_alert': "o6", 'process_injection_alert': "o7", 'brute_force_alert': "o8", 'credential_dump_alert': "o9", 'pass_hash_alert': "o10", "wmi_alert": 'o11',
    "compressed_encrypted_data_alert": 'o12', "data_stage_alert": 'o13', "dns_tunnel_alert": 'o14', "tor_alert": "o15", "nc_alert": "o16"
    }


STATE_MAP = {
    'disguised_exe_alert': "S0", 'file_hash_alert': "S0", 'email_attachment_alert': "S0",
    'backdoor_alert': "S1", 'powershell_exe_alert': "S1",
    'log_tamper_alert': "S2", 'lolbins_alert': "S2", 'process_injection_alert': "S2",
    'brute_force_alert': "S3", 'credential_dump_alert': "S3",
    'pass_hash_alert': "S4", 'wmi_alert': "S4",
    'compressed_encrypted_data_alert': "S5", 'data_stage_alert': "S5",
    'dns_tunnel_alert': "S6", 'tor_alert': "S6",
    'nc_alert': "S7"
}

STATE_INDEX = {"S0": 0,"S1": 1,"S2": 2,"S3": 3,"S4": 4,"S5": 5, "S6": 6, "S7": 7}
OBS_INDEX = {"o0": 0,"o1": 1,"o2": 2,"o3": 3,"o4": 4,"o5": 5,"o6": 6,"o7": 7,"o8": 8,"o9": 9,"o10": 10, "o11": 11, "o12": 12, "o13": 13, "o14": 14, "o15": 15, "o16": 16}

N       = 8
M       = 17
EPSILON = 1e-2

def load_dataset(path):
    data = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            obs_seq, state_seq = [], []
            for col in ["Time_1","Time_2","Time_3","Time_4","Time_5", "Time_6", "Time_7"]:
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

    # A[6] = np.zeros(N); A[6][0] = 1.0
    # A[7] = np.zeros(N); A[7][0] = 1.0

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
