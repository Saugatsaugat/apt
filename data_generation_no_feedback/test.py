import numpy as np
OBS_INDEX = {
    # Stage 0
    "disguised_exe_alert":          0,
    "email_attachment_alert":       1,
    "file_hash_alert":              2,
    # Stage 1
    "backdoor_alert":               3,
    "powershell_exe_alert":         4,
    # Stage 2
    "log_tamper_alert":             5,
    "lolbins_alert":                6,
    "process_injection_alert":      7,
    # Stage 3
    "brute_force_alert":            8,
    "credential_dump_alert":        9,
    # Stage 4
    "pass_hash_alert":              10,
    "wmi_alert":                    11,
    # Stage 5
    "compressed_encrypted_data_alert": 12,
    "data_stage_alert":             13,
    # Stage 6
    "dns_tunnel_alert":             14,
    "tor_alert":                    15,
    # Stage 8
    "nc_alert":                     16,
}

N, M = 8, 17
B = np.zeros((N, M))

# Each row = one state. Fill in observed counts per symbol.
stage_data = {
    0: {"disguised_exe_alert": 1811, "email_attachment_alert": 1861, "file_hash_alert": 1832},
    1: {"backdoor_alert": 2789, "powershell_exe_alert": 2715},
    2: {"log_tamper_alert": 910, "lolbins_alert": 910, "process_injection_alert": 929},
    3: {"brute_force_alert": 598, "credential_dump_alert": 563},
    4: {"pass_hash_alert": 273, "wmi_alert": 275},
    5: {"compressed_encrypted_data_alert": 127, "data_stage_alert": 133},
    6: {"dns_tunnel_alert": 49, "tor_alert": 47},
    7: {"nc_alert": 5408},          # stage 8 → state index 7
}

for state, obs_counts in stage_data.items():
    total = sum(obs_counts.values())
    for obs_name, count in obs_counts.items():
        obs_idx = OBS_INDEX[obs_name]
        B[state, obs_idx] = count / total

print("B before smoothing:")
print(np.round(B, 4))

# Laplace smoothing — add a small pseudocount to every cell
alpha_smooth = 1e-2   # try values between 1e-3 and 0.1

B_smoothed = B + alpha_smooth
B_smoothed /= B_smoothed.sum(axis=1, keepdims=True)   # re-normalise rows

print("\nB after smoothing (rows sum to 1):")
print(np.round(B_smoothed, 4))