import random
import itertools
import csv
import time
from config.constants import FilePaths
import os
from datetime import datetime, timedelta


OUTPUT_DIR = FilePaths.FOLDER_PATH / "manually_generated_dataset"
os.makedirs(OUTPUT_DIR, exist_ok=True)
output_file = OUTPUT_DIR / "apt_synthetic_event_log.csv"

start_all = time.time()
print(f"\nStarted at {start_all:.3f} seconds")

stages = {
    "S0": ["disguised_exe_alert", "file_hash_alert", "domain_name_alert", "email_attachment_alert"],
    "S1": ["unauth_file_registry_alert", "dll_hijack_alert", "backdoor_alert", "powershell_exe_alert"],
    "S2": ["log_tamper_alert", "obfuscated_call_alert", "lolbins_alert", "process_injection_alert"],
    "S3": ["brute_force_alert", "credential_dump_alert"],
    "S4": ["pass_hash_alert", "wmi_alert", "rdp_alert"],
    "S5": ["large_file_access_alert", "compressed_encrypted_data_alert", "data_stage_alert"],
    "S6": ["smtp_alert", "dns_tunnel_alert", "tor_alert"],
    "S7": ["binary_modify_alert"],
}

stage_names = list(stages.keys())

# Random Generators
os_list = ["Windows", "Linux", "macOS"]

def random_ip():
    return ".".join(str(random.randint(1, 254)) for _ in range(4))

def random_mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

def random_port():
    return random.randint(1024, 65535)


# Generate Valid Stage Sequences
def generate_valid_stage_sequences():
    valid_sequences = []

    # Type A: strictly increasing
    for r in range(1, len(stage_names) + 1):
        for combo in itertools.combinations(stage_names, r):
            valid_sequences.append(list(combo))

    # Type B: start with S7 and wrap
    for r in range(1, len(stage_names)):  # start from 1
        for combo in itertools.combinations(stage_names[:-1], r):
            valid_sequences.append(["S7"] + list(combo))

    # Remove duplicates
    return list({tuple(seq) for seq in valid_sequences})


# Generate Dataset by Length
def generate_dataset():
    valid_sequences = generate_valid_stage_sequences()
    headers = [
        "alert_type", "timestamp",
        "src_ip", "src_port", "src_os", "src_mac",
        "dst_ip", "dst_port", "dst_os", "dst_mac",
        "infected_host", "stage"
    ]
    base_time = datetime.now()

    with open(output_file, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(headers)
        total_rows = 0
        for stage_seq in valid_sequences:
            current_time = base_time
            for stage in stage_seq:
                alert = random.choice(stages[stage])
                row = [
                    alert,
                    current_time.strftime("%Y-%m-%d %H:%M:%S"),
                    random_ip(),
                    random_port(),
                    random.choice(os_list),
                    random_mac(),
                    random_ip(),
                    random_port(),
                    random.choice(os_list),
                    random_mac(),
                    random_ip(),
                    stage
                ]

                writer.writerow(row)
                total_rows += 1

                # Increment timestamp realistically
                current_time += timedelta(seconds=random.randint(5, 120))

    return total_rows


total = generate_dataset()

print(f"Generated {total} event rows")
print(f"Saved to: {output_file}")
print(f"Completed in {time.time() - start_all:.2f} seconds")