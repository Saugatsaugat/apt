from itertools import product

# First Model
# stages = {
#     0: ['disguised_exe_alert', 'file_hash_alert', 'email_attachment_alert'],
#     1: ['backdoor_alert', 'powershell_exe_alert'],
#     2: ['log_tamper_alert', 'lolbins_alert', 'process_injection_alert'],
#     3: ['brute_force_alert', 'credential_dump_alert'],
#     4: ['pass_hash_alert', 'wmi_alert'],
#     5: ['compressed_encrypted_data_alert', 'data_stage_alert'],
#     6: ['dns_tunnel_alert', 'tor_alert']
# }

# 2019 Paper
stages = {
    0: ['disguised_exe_alert', 'file_hash_alert', 'domain_alert'],
    1: ['ip_alert', 'ssl_alert', 'domain_flux_alert'],
    2: ['brute_force_alert', 'pass_hash_alert'],
    3: ['scan_alert'],
    4: ['tor_alert']
}

all_paths = []

# Generate paths ending at every stage
for end_stage in range(len(stages)):
    stage_lists = [stages[s] for s in range(end_stage + 1)]

    for path in product(*stage_lists):
        all_paths.append(path)

print(f"Total combinations: {len(all_paths)}")

# Print all combinations
for path in all_paths:
    print("|".join(path))