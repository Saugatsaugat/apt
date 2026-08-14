import csv
import shutil
from pathlib import Path

MISSING_CSV = "missing_observation_sequences.csv"
APT_CSV     = "old_apt.csv"
BACKUP_CSV  = "apt_before_append.csv"

STEP_COLS = [f"step_{i}" for i in range(1, 9)]

def load_missing(filepath):
    entries = []
    with open(filepath, newline="") as f:
        for row in csv.DictReader(f):
            steps = [row.get(c, "").strip() for c in STEP_COLS]
            count = int(row.get("count", 1))
            if any(steps) and count > 0:
                entries.append({"steps": steps, "count": count})
    total = sum(e["count"] for e in entries)
    print(f"[INFO] Loaded {len(entries)} unique sequences → {total} rows to add")
    return entries


def load_existing_sequences(filepath):
    existing = set()
    with open(filepath, newline="") as f:
        for row in csv.DictReader(f):
            seq = tuple(row.get(c, "").strip() for c in STEP_COLS)
            existing.add(seq)
    return existing


def append_missing(apt_path, missing_path, backup_path):
    apt_path     = Path(apt_path)
    missing_path = Path(missing_path)
    backup_path  = Path(backup_path)

    shutil.copy2(apt_path, backup_path)
    print(f"[INFO] Backup saved → {backup_path}")

    existing_seqs = load_existing_sequences(apt_path)
    print(f"[INFO] old_apt.csv currently has {len(existing_seqs)} unique sequences")

    entries = load_missing(missing_path)

    new_entries   = [e for e in entries if tuple(e["steps"]) not in existing_seqs]
    dupe_entries  = [e for e in entries if tuple(e["steps"])     in existing_seqs]
    rows_new      = sum(e["count"] for e in new_entries)
    rows_dupe     = sum(e["count"] for e in dupe_entries)

    print(f"[INFO] Sequences already present in old_apt.csv : {len(dupe_entries)} ({rows_dupe} rows) — will still be appended per count")
    print(f"[INFO] Brand-new sequences                  : {len(new_entries)} ({rows_new} rows)")

    rows_written = 0
    with open(apt_path, "a", newline="") as f:
        writer = csv.writer(f)
        for entry in entries:
            for _ in range(entry["count"]):
                writer.writerow(entry["steps"])
                rows_written += 1

    print(f"\n[DONE] Appended {rows_written} rows to {apt_path}")

    with open(apt_path, newline="") as f:
        total_rows = sum(1 for _ in f) - 1  # minus header
    print(f"[INFO] old_apt.csv now has {total_rows} total rows")

    final_seqs = load_existing_sequences(apt_path)
    missing_seqs = {tuple(e["steps"]) for e in entries}
    still_missing = missing_seqs - final_seqs
    print(f"[INFO] Missing sequences now present : {len(missing_seqs) - len(still_missing)}/{len(missing_seqs)}")
    if still_missing:
        print(f"[WARN] {len(still_missing)} sequences still not found (unexpected):")
        for s in list(still_missing)[:5]:
            print(f"       {s}")

if __name__ == "__main__":
    append_missing(APT_CSV, MISSING_CSV, BACKUP_CSV)