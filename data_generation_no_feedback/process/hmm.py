from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from datetime import datetime
from baseline.baseline_lookup import build_lookup_baseline, baseline_sequence_accuracy, baseline_stage_accuracy


TRAIN_CSV  = "data/train.csv"
TEST_CSV = "data/test.csv"

N_STATES   = 8
N_OBS      = 17
LOG_ZERO   = -np.inf
SMOOTH_EPS = 1e-4

STATE_NAMES = {
    0: "S0 Initial Access",
    1: "S1 Establish Foothold",
    2: "S2 Covering Tracks",
    3: "S3 Privilege Escalation",
    4: "S4 Lateral Movement",
    5: "S5 Data Collection & Preparation",
    6: "S6 Data Exfiltration",
    7: "S7 Non-Complete",
}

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

def lse(log_vals: np.ndarray) -> float:
    log_vals = np.asarray(log_vals, dtype=np.float64)
    finite   = log_vals[np.isfinite(log_vals)]
    if finite.size == 0:
        return LOG_ZERO
    x_star = finite.max()
    return x_star + np.log(np.sum(np.exp(finite - x_star)))

def get_initial_hmm_params():
    pi = np.array([0.9346, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093, 0.0093])

    # A = np.array([
    #     [0.0094, 0.4228, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5206],
    #     [0.0094, 0.0094, 0.6055, 0.0094, 0.0094, 0.0094, 0.0094, 0.3379],
    #     [0.0094, 0.0094, 0.0094, 0.2798, 0.0094, 0.0094, 0.0094, 0.6636],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.3476, 0.0094, 0.0094, 0.5958],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3866, 0.0094, 0.5568],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3455, 0.5979],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]
    #
    # ])
    #
    # B = np.array([
    #     [0.1498, 0.3883, 0.3391, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.4684, 0.4011, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.3589, 0.2625, 0.2558, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4607, 0.4089, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4450, 0.4246, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4143, 0.4553,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.4164, 0.4532, 0.0087],
    #     [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
    #      0.0086, 0.0086, 0.8621]])
    # A = np.array([
    #     [0.0094, 0.4223, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5211],
    #     [0.0094, 0.0094, 0.6045, 0.0094, 0.0094, 0.0094, 0.0094, 0.3389],
    #     [0.0094, 0.0094, 0.0094, 0.2812, 0.0094, 0.0094, 0.0094, 0.6622],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.3468, 0.0094, 0.0094, 0.5966],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3961, 0.0094, 0.5473],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3537, 0.5897],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]
    #
    # ])
    #
    # B = np.array([
    #     [0.3675, 0.4138, 0.0959, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.4982, 0.3713, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.2517, 0.2722, 0.3533, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4451, 0.4245, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4520, 0.4175, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4125, 0.4571,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.4106, 0.4589, 0.0087],
    #     [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
    #      0.0086, 0.0086, 0.8621]])
    # A = np.array([
    #     [0.0094, 0.4015, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.5419],
    #     [0.0094, 0.0094, 0.5728, 0.0094, 0.0094, 0.0094, 0.0094, 0.3706],
    #     [0.0094, 0.0094, 0.0094, 0.2869, 0.0094, 0.0094, 0.0094, 0.6564],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.3432, 0.0094, 0.0094, 0.6002],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3967, 0.0094, 0.5467],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3572, 0.5862],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]
    #
    # ])
    #
    # B = np.array([
    #     [0.3816, 0.4141, 0.0815, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.4975, 0.3720, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.2291, 0.2962, 0.3519, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4631, 0.4065, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4331, 0.4365, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4153, 0.4542,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.4146, 0.4549, 0.0087],
    #     [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
    #      0.0086, 0.0086, 0.8621]])

    # A = np.array([
    #     [0.0094, 0.4949, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.4485],
    #     [0.0094, 0.0094, 0.5696, 0.0094, 0.0094, 0.0094, 0.0094, 0.3738],
    #     [0.0094, 0.0094, 0.0094, 0.2806, 0.0094, 0.0094, 0.0094, 0.6628],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.3450, 0.0094, 0.0094, 0.5984],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3946, 0.0094, 0.5488],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3538, 0.5896],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]
    #
    # ])
    #
    # B = np.array([
    #     [0.6161, 0.1527, 0.1084, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.5878, 0.2817, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.2291, 0.3520, 0.2961, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4240, 0.4456, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4274, 0.4421, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.3945, 0.4751,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.4136, 0.4560, 0.0087],
    #     [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
    #      0.0086, 0.0086, 0.8621]])

    # A = np.array([
    #     [0.0094, 0.4957, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.4477],
    #     [0.0094, 0.0094, 0.5714, 0.0094, 0.0094, 0.0094, 0.0094, 0.3720],
    #     [0.0094, 0.0094, 0.0094, 0.2791, 0.0094, 0.0094, 0.0094, 0.6643],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.3445, 0.0094, 0.0094, 0.5989],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3839, 0.0094, 0.5595],
    #     [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3393, 0.6041],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
    #     [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]
    #
    # ])
    #
    # B = np.array([
    #     [0.1020, 0.6685, 0.1067, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.3910, 0.5878, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.4333, 0.2874, 0.1565, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
    #      0.0088, 0.0088, 0.0088],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.5054, 0.3641, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4621, 0.4075, 0.0087, 0.0087,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.3829, 0.4867,
    #      0.0087, 0.0087, 0.0087],
    #     [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
    #      0.4299, 0.4397, 0.0087],
    #     [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
    #      0.0086, 0.0086, 0.8621]])

    A = np.array([
        [0.0094, 0.8122, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.1312],
        [0.0094, 0.0094, 0.6918, 0.0094, 0.0094, 0.0094, 0.0094, 0.2516],
        [0.0094, 0.0094, 0.0094, 0.2414, 0.0094, 0.0094, 0.0094, 0.7020],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.3476, 0.0094, 0.0094, 0.5958],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3866, 0.0094, 0.5568],
        [0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.0094, 0.3455, 0.5979],
        [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250],
        [0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250, 0.1250]

    ])

    B = np.array([
        [0.1965, 0.3682, 0.3125, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
         0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.4805, 0.3891, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.3612, 0.2609, 0.2551, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088, 0.0088,
         0.0088, 0.0088, 0.0088],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4607, 0.4089, 0.0087, 0.0087, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4450, 0.4246, 0.0087, 0.0087,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.4143, 0.4553,
         0.0087, 0.0087, 0.0087],
        [0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087, 0.0087,
         0.4164, 0.4532, 0.0087],
        [0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086, 0.0086,
         0.0086, 0.0086, 0.8621]])

    A  /= A.sum(axis=1, keepdims=True)
    B  /= B.sum(axis=1, keepdims=True)
    pi /= pi.sum()
    return np.log(A), np.log(B), np.log(pi)

def forward(log_A, log_B, log_pi, obs):
    T, N = len(obs), log_A.shape[0]
    log_alpha = np.full((T, N), LOG_ZERO)
    log_alpha[0] = log_pi + log_B[:, obs[0]]
    for t in range(1, T):
        for j in range(N):
            log_alpha[t, j] = (lse(log_alpha[t-1] + log_A[:, j]) + log_B[j, obs[t]])
    log_L = lse(log_alpha[T - 1])
    return log_alpha, log_L

def backward(log_A, log_B, obs):
    T, N = len(obs), log_A.shape[0]
    log_beta = np.full((T, N), LOG_ZERO)
    log_beta[T - 1] = 0.0
    for t in range(T - 2, -1, -1):
        for i in range(N):
            log_beta[t, i] = lse(log_A[i, :] + log_B[:, obs[t + 1]] + log_beta[t + 1, :])
    return log_beta

def e_step(log_A, log_B, obs, log_alpha, log_beta, log_L):
    T, N = len(obs), log_A.shape[0]
    log_gamma = log_alpha + log_beta - log_L
    log_xi    = np.full((T - 1, N, N), LOG_ZERO)
    for t in range(T - 1):
        for i in range(N):
            log_xi[t, i, :] = (log_alpha[t, i] + log_A[i, :] + log_B[:, obs[t + 1]] + log_beta[t + 1, :] - log_L)
    return log_gamma, log_xi

def m_step(all_obs: list[np.ndarray], all_log_gamma: list[np.ndarray], all_log_xi: list[np.ndarray], N: int, M: int, weights: np.ndarray,) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    # K        = len(all_obs)
    log_eps  = np.log(SMOOTH_EPS)
    log_w    = np.log(weights.astype(np.float64))
    log_W    = np.log(weights.sum())

    log_pi_raw = np.array([lse(log_w + np.array([lg[0, i] for lg in all_log_gamma])) - log_W for i in range(N)])
    log_pi_smooth = np.array([lse(np.array([v, log_eps])) for v in log_pi_raw])
    new_log_pi    = log_pi_smooth - lse(log_pi_smooth)

    new_log_A = np.full((N, N), LOG_ZERO)
    for i in range(N):
        log_num_A = np.full(N, LOG_ZERO)
        for j in range(N):
            s_xi  = np.array([lse(lx[:, i, j]) for lx in all_log_xi])
            log_num_A[j] = lse(log_w + s_xi)

        # s_gam = np.array([lse(lg[:-1, i]) for lg in all_log_gamma])
        # log_den_A = lse(log_w + s_gam)
        log_num_A_smooth = np.array([lse(np.array([v, log_eps])) for v in log_num_A])
        new_log_A[i] = log_num_A_smooth - lse(log_num_A_smooth)

    new_log_B = np.full((N, M), LOG_ZERO)
    for j in range(N):
        log_num = np.full(M, LOG_ZERO)
        for v in range(M):
            inner_vals = []
            for k, (obs, lg) in enumerate(zip(all_obs, all_log_gamma)):
                mask = (obs == v)
                if np.any(mask):
                    inner_lse = lse(lg[mask, j])
                    inner_vals.append(log_w[k] + inner_lse)
            if inner_vals:
                log_num[v] = lse(np.array(inner_vals))

        log_num_smooth = np.array([lse(np.array([log_num[v], log_eps])) for v in range(M)])
        new_log_B[j] = log_num_smooth - lse(log_num_smooth)

    return new_log_pi, new_log_A, new_log_B

def baum_welch(all_obs: list[np.ndarray], N: int, M: int, log_A: np.ndarray, log_B: np.ndarray, log_pi: np.ndarray, weights: np.ndarray,epsilon: float = 1e-5,
    max_iters: int = 100_000, verbose: bool  = True) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, list[float]]:

    converged_at    = 0
    log_likelihoods = []

    for iteration in range(max_iters):
        # print pi, A, B values at each iteration
        # print_pi_A_B(log_likelihoods, iteration, log_pi, log_A, log_B)

        all_log_gamma = []
        all_log_xi    = []
        total_logL    = 0.0

        for k, obs in enumerate(all_obs):
            log_alpha, log_L = forward(log_A, log_B, log_pi, obs)
            log_beta = backward(log_A, log_B, obs)
            log_gamma, log_xi = e_step(log_A, log_B, obs, log_alpha, log_beta, log_L)
            all_log_gamma.append(log_gamma)
            all_log_xi.append(log_xi)
            total_logL += weights[k] * log_L

        log_likelihoods.append(total_logL)

        if iteration > 0:
            delta = log_likelihoods[-1] - log_likelihoods[-2]
            if delta < -1e-6:
                print(f" [WARNING] Log-likelihood DECREASED by {abs(delta):.2e} "
                      f"at iter {iteration} — possible numerical error.")
            if abs(delta) < epsilon:
                converged_at = iteration
                if verbose:
                    print(f"  Converged at iteration {iteration}.")
                break

        log_pi, log_A, log_B = m_step(all_obs, all_log_gamma, all_log_xi, N, M, weights)

    return log_pi, log_A, log_B, converged_at, log_likelihoods

def viterbi(log_pi, log_A, log_B, obs_seq):
    N = log_A.shape[0]
    T = len(obs_seq)
    log_delta = np.full((T, N), LOG_ZERO)
    psi = np.zeros((T, N), dtype=int)
    log_delta[0] = log_pi + log_B[:, obs_seq[0]]
    for t in range(1, T):
        for j in range(N):
            scores = log_delta[t-1] + log_A[:, j]
            psi[t, j] = np.argmax(scores)
            log_delta[t, j] = scores[psi[t, j]] + log_B[j, obs_seq[t]]
    states = np.zeros(T, dtype=int)
    states[T-1] = np.argmax(log_delta[T - 1])
    for t in range(T - 2, -1, -1):
        states[t] = psi[t + 1, states[t + 1]]
    return states

def compute_table3_accuracy(log_pi, log_A, log_B, observation_sequences, true_state_sequences, weights, k):
    n_correct, N_total = 0.0, 0.0
    for obs_seq, true_states, w in zip(observation_sequences, true_state_sequences, weights):
        if len(obs_seq) < k:
            continue
        pred_k = viterbi(log_pi, log_A, log_B, obs_seq[:k])
        if np.array_equal(pred_k, true_states[:k]):
            n_correct += w
        N_total += w
    accuracy = n_correct / N_total if N_total > 0 else 0.0
    return accuracy, n_correct, N_total

def forward_step_log(log_alpha_prev, log_A, log_B, o_t):
    N = log_A.shape[0]
    log_alpha_t = np.array([
        lse(log_alpha_prev + log_A[:, j]) + log_B[j, o_t]
        for j in range(N)
    ])
    log_alpha_t -= lse(log_alpha_t)
    return log_alpha_t

def algorithm3_next_step(log_pi, log_A, log_B, obs_seq):
    log_alpha = log_pi + log_B[:, obs_seq[0]]
    log_alpha -= lse(log_alpha)
    for o_t in obs_seq[1:]:
        log_alpha = forward_step_log(log_alpha, log_A, log_B, o_t)
    log_next = np.array([lse(log_alpha + log_A[:, j]) for j in range(log_A.shape[0])])
    log_next -= lse(log_next)
    sorted_idx = np.argsort(-log_next)
    return log_next, int(sorted_idx[0]), sorted_idx[:2]

def table4_next_step_accuracy(log_pi, log_A, log_B, observation_sequences, state_sequences, weights, k):
    top1_correct, top2_correct, total = 0.0, 0.0, 0.0
    for obs_seq, true_states, w in zip(observation_sequences, state_sequences, weights):
        if len(obs_seq) <= k:
            continue
        _, top1, top2 = algorithm3_next_step(log_pi, log_A, log_B, obs_seq[:k])
        true_next = true_states[k]
        if top1 == true_next:
            top1_correct += w
        if true_next in top2:
            top2_correct += w
        total += w
    top1_acc = top1_correct / total if total else 0.0
    top2_acc = top2_correct / total if total else 0.0
    return top1_acc, top2_acc, total

def plot_log_likelihood(log_likelihoods):
    plt.figure(figsize=(9, 5))
    plt.plot(log_likelihoods, linewidth=2, color='steelblue')
    plt.title("HMM Training Convergence — Weighted Log-Likelihood", fontsize=14)
    plt.xlabel("EM Iteration",          fontsize=12)
    plt.ylabel("Σ_k  w_k · log P(O^(k)|λ)", fontsize=12)
    plt.grid(True, alpha=0.4)
    plt.tight_layout()
    plt.savefig("hmm_convergence.png", dpi=150)
    plt.show()
    print("  Plot saved -> hmm_convergence.png")

def load_weighted_training_sequences(csv_path: Path, obs_mapping: dict) -> tuple[list[np.ndarray], np.ndarray]:
    df = pd.read_csv(csv_path)
    obs_cols = ['Time_1', 'Time_2', 'Time_3', 'Time_4', 'Time_5', 'Time_6', 'Time_7']
    all_obs = []
    weights = []
    true_state_seqs = []

    for _, row in df.iterrows():
        alerts = [row[c] for c in obs_cols if pd.notna(row[c])]
        encoded = [obs_mapping[a] for a in alerts if a in obs_mapping]
        states = [state_map[a] for a in alerts if a in state_map]
        if len(encoded) >= 2:
            all_obs.append(np.array(encoded, dtype=int))
            weights.append(int(row['count']))
            true_state_seqs.append(np.array(states, dtype=int))

    return all_obs,true_state_seqs, np.array(weights, dtype=np.float64)

def load_training_sequences(csv_path: Path) -> list[np.ndarray]:
    df = pd.read_csv(csv_path)
    sequences = []
    for _, row in df.iterrows():
        seq = row.dropna().astype(int).tolist()
        if len(seq) > 1:
            sequences.append(np.array(seq, dtype=int))
    return sequences

def load_test_scenario(csv_path, obs_mapping, st_map):
    df = pd.read_csv(csv_path)
    obs_cols = ['Time_1', 'Time_2', 'Time_3', 'Time_4', 'Time_5', 'Time_6', 'Time_7']
    test_obs_seqs, true_state_seqs, weights = [], [], []
    for _, row in df.iterrows():
        alerts = [row[c] for c in obs_cols if pd.notna(row[c])]
        obs = [obs_mapping[a] for a in alerts if a in obs_mapping]
        states = [st_map[a]  for a in alerts if a in st_map]
        if len(obs) >= 2:
            test_obs_seqs.append(np.array(obs, dtype=int))
            true_state_seqs.append(np.array(states, dtype=int))
            weights.append(int(row['count']))
    return test_obs_seqs, true_state_seqs, np.array(weights, dtype=np.float64)

def stage_level_accuracy(pi, A, B, obs_seqs, state_seqs, weights):
    total_correct = 0
    total_stages = 0

    stage_total = np.zeros(N_STATES, dtype=np.int64)
    stage_correct = np.zeros(N_STATES, dtype=np.int64)

    for obs_seq, true_states, w in zip(obs_seqs, state_seqs, weights):
        pred = viterbi(pi, A, B, obs_seq)

        true_states = np.asarray(true_states)
        pred = np.asarray(pred)
        w = int(w)

        correct = (pred == true_states)

        total_correct += correct.sum() * w
        total_stages += len(true_states) * w

        for s in range(N_STATES):
            mask = (true_states == s)
            stage_total[s] += mask.sum() * w
            stage_correct[s] += (pred[mask] == s).sum() * w

    overall_acc = total_correct / total_stages if total_stages > 0 else 0.0

    print("STAGE-LEVEL ACCURACY")
    print(f"Total individual stages evaluated : {total_stages}")
    print(f"Overall stage-level accuracy : {overall_acc*100:.2f}%")
    print()
    print(f"{'Stage':<30} {'Total':>8} {'Correct':>10} {'Accuracy':>10}")

    for s in range(N_STATES):
        acc = stage_correct[s] / stage_total[s] if stage_total[s] > 0 else 0.0
        print(
            f"{STATE_NAMES[s]:<30} "
            f"{stage_total[s]:>8} "
            f"{stage_correct[s]:>10} "
            f"{acc*100:>9.2f}%"
        )

    return overall_acc

def print_pi_A_B(log_likelihoods, iteration, pi, A, B):
    print("--" * 50)
    print(f"At Iteration : {iteration}, "
          f"\tLog-Likelihood: {log_likelihoods[-1] if log_likelihoods else 'empty'}\t")
    print(f"A =\n{np.exp(A)}")
    print(f"B =\n{np.exp(B)}")
    print(f"Pi = {np.exp(pi)}")

def main():
    print(f"\nLoading Training Data...")
    all_train_obs, train_state_seqs,  weights = load_weighted_training_sequences(TRAIN_CSV, observation_mapping)
    print(f"  Unique sequences : {len(all_train_obs)}")

    print("\nInitializing HMM parameters...")
    log_A, log_B, log_pi = get_initial_hmm_params()
    print("Done")

    print(f"\nTraining Started at {datetime.now()}")
    log_pi_t, log_A_t, log_B_t, converged_at, log_likelihoods = baum_welch( all_obs = all_train_obs, N = N_STATES, M = N_OBS, log_A = log_A, log_B = log_B,log_pi = log_pi,
        weights= weights,epsilon = 1e-5, max_iters = 1000, verbose = True )

    print(f"\nConverged at iteration : {converged_at}")
    print(f"\nFinal A =\n{np.exp(log_A_t)}")
    print(f"\nFinal B =\n{np.exp(log_B_t)}")
    print(f"\nFinal Pi = {np.exp(log_pi_t)}")

    print(f"\nLoading test scenarios from: {TEST_CSV}")
    test_obs_seqs, true_state_seqs, test_weights = load_test_scenario(TEST_CSV, observation_mapping, state_map)
    # print(test_obs_seqs)

    lookup = build_lookup_baseline(all_train_obs, train_state_seqs)

    print("\nBaseline (lookup) Sequence-level Accuracy:")
    for k in [2, 3, 4, 5, 6, 7]:
        acc, n, N = baseline_sequence_accuracy(lookup, test_obs_seqs, true_state_seqs, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    print("\nBaseline (lookup) Stage-level Accuracy:")
    overall_acc, all_true, all_pred = baseline_stage_accuracy(lookup, test_obs_seqs, true_state_seqs)
    print(f"Overall: {overall_acc * 100:.2f}%")


    print("\nMost Likely Stage Prediction (Table 3):")
    for k in [2, 3, 4, 5, 6, 7]:
        acc, n, N = compute_table3_accuracy(log_pi_t, log_A_t, log_B_t, test_obs_seqs, true_state_seqs, test_weights, k)
        print(f"k={k}: accuracy={acc:.4f}  ({n}/{N})")

    # Stage-Level Accuracy
    stage_level_accuracy(log_pi_t, log_A_t, log_B_t, test_obs_seqs, true_state_seqs, test_weights )

    print("\nNext Stage Prediction (Table 4):")
    for k in [2, 3, 4, 5, 6]:
        t1, t2, total = table4_next_step_accuracy( log_pi_t, log_A_t, log_B_t, test_obs_seqs, true_state_seqs, test_weights, k)
        print(f"  k={k}:  Top-1={t1:.4f}   Top-2={t2:.4f}   N={total}")

    print(f"Competed at {datetime.now()}")
    print("\nPlotting weighted log-likelihood convergence ...")
    plot_log_likelihood(log_likelihoods)


if __name__ == "__main__":
    main()