import csv
import argparse
from itertools import product
from pathlib import Path

STAGE_ALERTS_BASE = {
    0: ["disguised_exe_alert", "file_hash_alert", "email_attachment_alert"],
    1: ["backdoor_alert", "powershell_exe_alert"],
    2: ["log_tamper_alert", "lolbins_alert", "process_injection_alert"],
    3: ["brute_force_alert", "credential_dump_alert"],
    4: ["pass_hash_alert", "wmi_alert"],
    5: ["compressed_encrypted_data_alert", "data_stage_alert"],
    6: ["dns_tunnel_alert", "tor_alert"],
    8: ["nc_alert"],
    9: ["persistence_loop_alert"],
}

S7_AS_LAST  = ["powershell_exe_alert", "binary_modify_alert", "backdoor_alert"]  # Scenario 8
S7_AS_FIRST = ["binary_modify_alert"]

STAGE_NAMES = {
    0: "Initial Access",
    1: "Establish Foothold",
    2: "Covering Tracks",
    3: "Privilege Escalation",
    4: "Lateral Movement",
    5: "Data Collection & Preparation",
    6: "Data Exfiltration",
    7: "Persistence Loop",
    8: "Non Complete",
    9: "Persistence",
}

APT_STAGE_SEQUENCES = [
    (0, 8),
    (0, 1, 8),
    (0, 1, 2, 8),
    (0, 1, 2, 3, 8),
    (0, 1, 2, 3, 4, 8),
    (0, 1, 2, 3, 4, 5, 8),
    (0, 1, 2, 3, 4, 5, 6, 8),
    (0, 1, 2, 3, 4, 5, 6, 7),
    (7, 2, 9),
    (7, 2, 3, 9),
    (7, 2, 3, 4, 9),
    (7, 2, 3, 4, 5, 9),
    (7, 2, 3, 4, 5, 6, 9),
    (7, 3, 9),

    (7, 3, 4, 9),
    (7, 3, 4, 5, 9),
    (7, 3, 4, 5, 6, 9),
    (7, 4, 9),
    (7, 4, 5, 9),
    (7, 4, 5, 6, 9),
    (7, 5, 9),

    (7, 5, 6, 9),
    (7, 6, 9),
]

MAX_STEPS = 8

def get_stage_alerts(stages: tuple) -> dict:
    s7_alerts = S7_AS_LAST if stages[-1] == 7 else S7_AS_FIRST
    return {**STAGE_ALERTS_BASE, 7: s7_alerts}

def load_existing_sequences(filepath: str) -> set:
    existing = set()
    with open(filepath, newline="") as f:
        for row in csv.DictReader(f):
            seq = tuple(v for v in row.values() if v.strip())
            if seq:
                existing.add(seq)
    print(f"[INFO] Loaded {len(existing)} existing sequences from '{filepath}'")
    return existing

def generate_all_expected() -> dict:
    seq_to_scenario = {}
    total = 0
    for num, stages in enumerate(APT_STAGE_SEQUENCES, 1):
        sa = get_stage_alerts(stages)
        combos = list(product(*[sa[s] for s in stages]))
        total += len(combos)
        for combo in combos:
            if combo not in seq_to_scenario:
                seq_to_scenario[combo] = (num, stages)
    print(f"[INFO] Total expected sequences: {total}  |  Unique: {len(seq_to_scenario)}")
    return seq_to_scenario

def find_missing(existing: set, expected: dict) -> list:
    records = []
    for obs_seq, (scenario_num, stages) in sorted(
            expected.items(), key=lambda x: (x[1][0], x[0])):
        if obs_seq not in existing:
            record = {
                "apt_scenario_number": scenario_num,
                "stage_sequence":      "→".join(f"S{s}" for s in stages),
                "stage_names":         "→".join(STAGE_NAMES[s] for s in stages),
                "num_stages":          len(stages),
                "num_alerts":          len(obs_seq),
                "count":               1,
            }
            for i in range(1, MAX_STEPS + 1):
                record[f"step_{i}"] = obs_seq[i - 1] if i <= len(obs_seq) else ""
            records.append(record)
    return records

def print_summary(expected: dict, existing: set, missing: list):
    print("\n── Per-scenario coverage ────────────────────────────────────────────────────")
    print(f"{'#':>3}  {'Stage sequence':<46}  {'Found':>5}  {'Total':>5}  {'Missing':>7}")
    print("─" * 76)
    for num, stages in enumerate(APT_STAGE_SEQUENCES, 1):
        sa     = get_stage_alerts(stages)
        combos = set(product(*[sa[s] for s in stages]))
        found  = len(combos & existing)
        total  = len(combos)
        label  = "→".join(f"S{s}" for s in stages)
        s7_note = " [S7×3]" if stages[-1] == 7 else (" [S7×1]" if stages[0] == 7 else "")
        print(f"{num:>3}  {label:<46}  {found:>5}  {total:>5}  {total-found:>7}{s7_note}")
    print("─" * 76)
    print(f"     {'TOTAL':<46}  {len(existing):>5}  {len(expected):>5}  {len(missing):>7}")
    print()

def write_missing_csv(records: list, filepath: str):
    if not records:
        print("[INFO] No missing sequences — output file not written.")
        return
    fieldnames = [
        "apt_scenario_number", "stage_sequence", "stage_names",
        "num_stages", "num_alerts", "count",
    ] + [f"step_{i}" for i in range(1, MAX_STEPS + 1)]
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)
    print(f"[INFO] Wrote {len(records)} missing sequences to '{filepath}'")
    print(f"[INFO] Edit the 'count' column, then run generate_dataset_model2.py")

def main():
    parser = argparse.ArgumentParser(description="Find missing APT observation sequences.")
    parser.add_argument("--existing",      default="unique_rows_by_observations.csv")
    parser.add_argument("--output",        default="missing_observation_sequences.csv")
    parser.add_argument("--default-count", type=int, default=1)
    args = parser.parse_args()

    existing = load_existing_sequences(args.existing)
    expected = generate_all_expected()
    missing  = find_missing(existing, expected)
    for rec in missing:
        rec["count"] = args.default_count

    print_summary(expected, existing, missing)
    write_missing_csv(missing, args.output)

if __name__ == "__main__":
    main()
