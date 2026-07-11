import csv
import json
from collections import defaultdict

INPUT_PATH = "ordered_apt_scenarios_based_on_first_alert_timestamp.csv"
OUTPUT_JSON_PATH = "grouped_by_stage_and_observation.json"

TIME_COLS = ["Time_1", "Time_2", "Time_3", "Time_4", "Time_5"]
TIMESTAMP_COL = "timestamp_of_first_alert"

STATE_MAP = {
    'disguised_exe_alert': 'S1', 'hash_alert': 'S1', 'domain_alert': 'S1',
    'ip_alert': 'S2', 'ssl_alert': 'S2', 'domain_flux_alert': 'S2',
    'brute_force_alert': 'S3', 'pass_hash_alert': 'S3',
    'scan_alert': 'S4',
    'tor_alert': 'S5',
    'nc_alert': 'S6',
}


def observation_sequence(row):
    seq = []
    for c in TIME_COLS:
        val = row[c]
        if val is not None and val.strip() != "":
            seq.append(val.strip())
    return tuple(seq)


def stage_sequence(obs_seq):
    return tuple(STATE_MAP[o] for o in obs_seq)


def load_rows(path):
    rows = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            obs_seq = observation_sequence(row)
            rows.append({
                "row_index": i,
                "full_row": dict(row),
                "obs_seq": obs_seq,
                "stage_seq": stage_sequence(obs_seq),
            })
    return rows


def build_grouped_structure(rows):
    grouped = defaultdict(lambda: defaultdict(list))
    for r in rows:
        entry = dict(r["full_row"])
        entry["row_index"] = r["row_index"]     # keep traceability to source file
        grouped[r["stage_seq"]][r["obs_seq"]].append(entry)

    result = {}
    for stage_seq, obs_dict in grouped.items():
        result[stage_seq] = {}
        for obs_seq, dup_rows in obs_dict.items():
            result[stage_seq][obs_seq] = {
                "rows": dup_rows,
                "count": len(dup_rows),
            }
    return result


def print_structure(grouped):
    for stage_seq, obs_dict in grouped.items():
        total_rows_in_stage = sum(v["count"] for v in obs_dict.values())
        print(f"\n{','.join(stage_seq)}  (total rows: {total_rows_in_stage}, "
              f"unique observation sequences: {len(obs_dict)})")
        for obs_seq, info in sorted(obs_dict.items(), key=lambda kv: -kv[1]["count"]):
            print(f"    {','.join(obs_seq):<70} count={info['count']}")


def to_json_serializable(grouped):
    out = {}
    for stage_seq, obs_dict in grouped.items():
        stage_key = ",".join(stage_seq)
        out[stage_key] = {}
        for obs_seq, info in obs_dict.items():
            obs_key = ",".join(obs_seq)
            out[stage_key][obs_key] = info
    return out


def main():
    rows = load_rows(INPUT_PATH)
    grouped = build_grouped_structure(rows)

    print(f"Total rows: {len(rows)}")
    print(f"Unique stage sequences: {len(grouped)}")
    all_obs = set(r["obs_seq"] for r in rows)
    print(f"Unique observation sequences: {len(all_obs)}")

    print_structure(grouped)

    serializable = to_json_serializable(grouped)
    with open(OUTPUT_JSON_PATH, "w") as f:
        json.dump(serializable, f, indent=2)
    print(f"\nSaved grouped structure to: {OUTPUT_JSON_PATH}")


if __name__ == "__main__":
    main()