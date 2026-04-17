import numpy as np
import pandas as pd
from config.constants import FilePaths


size = FilePaths.FILE_SIZE
current_folder_name = "data_generation_feedback_but_optimized_observations"
# TRAIN_DATASET_DIR = FilePaths.FOLDER_PATH / current_folder_name/ f"training_and_testing_10000000/apt_scenario_of_train.csv"
TEST_DATASET_DIR = FilePaths.FOLDER_PATH / current_folder_name/ f"training_and_testing_10000000/apt_scenario_of_test.csv"

# region forward step
def forward_step(alpha_prev, A, B, o_t):
    N = A.shape[0]
    alpha_t = np.zeros(N)
    for i in range(N):
        alpha_t[i] = np.sum(alpha_prev * A[:, i]) * B[i, o_t]
    alpha_t /= np.sum(alpha_t)
    return alpha_t
# endregion

# region next step algorithm
def algorithm3_next_step(pi, A, B, obs_seq):
    alpha = pi * B[:, obs_seq[0]]
    alpha /= np.sum(alpha)

    for o_t in obs_seq[1:]:
        alpha = forward_step(alpha, A, B, o_t)

    next_probs = np.dot(alpha, A)
    next_probs /= np.sum(next_probs)

    sorted_idx = np.argsort(-next_probs)
    top1 = sorted_idx[0]
    top2 = sorted_idx[:2]
    # print(obs_seq, "States: ", top2+1)

    return next_probs, top1, top2
# endregion

# region next step accuracy
def table4_next_step_accuracy(pi, A, B, observation_sequences, state_sequences, k):
    top1_correct = 0
    top2_correct = 0
    total = 0

    for obs_seq, true_states in zip(observation_sequences, state_sequences):
        if len(obs_seq) <= k :
            continue

        obs_k = obs_seq[:k]
        true_next = true_states[k]
        # print("True States: ", true_states)

        _, top1, top2 = algorithm3_next_step(pi, A, B, obs_k)

        if top1 == true_next:
            top1_correct += 1
        if true_next in top2:
            top2_correct += 1

        total += 1

    top1_acc = top1_correct / total if total else 0
    top2_acc = top2_correct / total if total else 0

    return top1_acc, top2_acc, total
#endregion

# region Pi, A, B
##mine new
A = np.array(
[[0.00935054, 0.93454625, 0.00935054, 0.00935054, 0.00935054, 0.00935054, 0.00935054, 0.00935054],
 [0.00950545, 0.00950545, 0.47383849, 0.00950545, 0.00950545, 0.00950545, 0.00950545, 0.46912879],
 [0.00950443, 0.00950443, 0.00950443, 0.40101346, 0.00950443, 0.00950443, 0.00950443, 0.54195996],
 [0.00950474, 0.00950474, 0.00950474, 0.00950474, 0.44781931, 0.00950474, 0.00950474, 0.49515222],
 [0.00950448, 0.00950448, 0.00950448, 0.00950448, 0.00950448, 0.44937863, 0.00950448, 0.4935945 ],
 [0.00942811, 0.00942811, 0.00942811, 0.00942811, 0.00942811, 0.00942811, 0.9340032,  0.00942811],
 [0.9345556,  0.0093492,  0.0093492,  0.0093492,  0.0093492,  0.0093492, 0.0093492,  0.0093492 ],
 [0.93453586, 0.00935202, 0.00935202, 0.00935202, 0.00935202, 0.00935202, 0.00935202, 0.00935202]]
)

B = np.array(
 [[0.28862398, 0.29197092, 0.29659296, 0.0087723, 0.0087723, 0.0087723,  0.0087723,  0.0087723, 0.0087723, 0.0087723, 0.0087723, 0.0087723, 0.0087723, 0.0087723, 0.0087723 ,0.0087723 ,0.0087723 ],
 [0.00869761, 0.00869761, 0.00869761 ,0.44061657, 0.42891934, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761, 0.00869761],
 [0.0087763 , 0.0087763 , 0.0087763 , 0.0087763 , 0.0087763  ,0.29033969 ,0.29034484, 0.29644727, 0.0087763 , 0.0087763,  0.0087763 , 0.0087763, 0.0087763,  0.0087763 , 0.0087763 , 0.0087763 ,0.0087763 ],
 [0.00870782, 0.00870782 ,0.00870782 ,0.00870782, 0.00870782 ,0.00870782 ,0.00870782, 0.00870782, 0.44782337, 0.4215593,  0.00870782 ,0.00870782, 0.00870782, 0.00870782, 0.00870782, 0.00870782, 0.00870782],
 [0.00872319, 0.00872319 ,0.00872319, 0.00872319, 0.00872319 ,0.00872319 ,0.00872319, 0.00872319, 0.00872319, 0.00872319, 0.43304159 ,0.43611054, 0.00872319, 0.00872319, 0.00872319, 0.00872319, 0.00872319],
 [0.00877471, 0.00877471 ,0.00877471 ,0.00877471, 0.00877471 ,0.00877471 ,0.00877471, 0.00877471, 0.00877471, 0.00877471, 0.00877471 ,0.00877471 ,0.42413094, 0.44424839, 0.00877471, 0.00877471, 0.00877471],
 [0.00877486, 0.00877486 ,0.00877486 ,0.00877486, 0.00877486 ,0.00877486 ,0.00877486, 0.00877486, 0.00877486, 0.00877486, 0.00877486 ,0.00877486 ,0.00877486, 0.00877486, 0.12896464, 0.12369641, 0.62449091],
 [0.00862602, 0.00862602 ,0.00862602 ,0.00862602, 0.00862602 ,0.00862602 ,0.00862602, 0.00862602, 0.00862602, 0.00862602, 0.00862602 ,0.00862602, 0.00862602 ,0.00862602, 0.00862602, 0.00862602, 0.8619837 ]]
)

pi = np.array([0.93457809, 0.00934599, 0.00934599, 0.00934599, 0.00934599, 0.00934599, 0.00934599, 0.00934599])

# endregion


observations_map = [
    "disguised_exe_alert", "file_hash_alert", "email_attachment_alert",  # STAGE 0: INITIAL ACCESS
    "backdoor_alert", "powershell_exe_alert",  # STAGE 1: ESTABLISH FOOTHOLD
    "log_tamper_alert", "lolbins_alert", "process_injection_alert",  # STAGE 2: COVERING TRACKS
    "brute_force_alert", "credential_dump_alert",  # STAGE 3: PRIVILEGE ESCALATION
    "pass_hash_alert", "wmi_alert",  # STAGE 4: LATERAL MOVEMENT
    "compressed_encrypted_data_alert", "data_stage_alert",  # STAGE 5: DATA COLLECTION AND PREPARATION
    "dns_tunnel_alert", "tor_alert",  # STAGE 6: DATA EXFILTRATION
    "binary_modify_alert",
    "nc_alert",
    "persistence_loop_alert"
]

obs_map = {obs: i for i, obs in enumerate(observations_map)}

test_df = pd.read_csv(TEST_DATASET_DIR)

test_obs_seqs_str = test_df.apply(lambda row: row.dropna().tolist(), axis=1).tolist()
test_obs_seqs = [[obs_map[alert] for alert in seq if alert in obs_map] for seq in test_obs_seqs_str]

state_map = {
    "disguised_exe_alert": 0, "file_hash_alert": 0, "email_attachment_alert": 0,
    "backdoor_alert": 1, "powershell_exe_alert": 1,
    "log_tamper_alert": 2, "lolbins_alert": 2, "process_injection_alert": 2,
    "brute_force_alert": 3, "credential_dump_alert": 3,
    "pass_hash_alert": 4, "wmi_alert": 4,
    "compressed_encrypted_data_alert": 5, "data_stage_alert": 5,
    "dns_tunnel_alert": 6, "tor_alert": 6,
    "binary_modify_alert" : 7,
    "nc_alert": 8,
    "persistence_loop_alert": 9
}

test_alert_seqs = test_df.apply(lambda row: row.dropna().tolist(), axis=1).tolist()

true_state_seqs = []
for alert_seq in test_alert_seqs:
    state_seq = [state_map[a] for a in alert_seq if a in state_map]
    true_state_seqs.append(state_seq)

for k in [3, 4, 5, 6, 7]:
    top1_acc, top2_acc, N = table4_next_step_accuracy(pi, A, B, test_obs_seqs, true_state_seqs, k=k)
    print("No. of Obs = ", k)
    print("One-stage prediction accuracy:", top1_acc)
    print("Two-stage accuracy:", top2_acc)
    print("Total scenarios:", N)
    print("\n")


