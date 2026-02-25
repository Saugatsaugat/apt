from pathlib import Path

import pandas as pd
from datetime import timedelta

size = 30000  # File size
project_root = Path(__file__).resolve().parents[3]
CORR_FILE = project_root / "backup" / "apt" / "dataset" / "correlation_dataset.csv"
ALERTS_FILE = project_root / "backup" / "apt" / "dataset" / f"dataset_generated_{size}.csv"
OUTPUT_FILE = project_root / "backup" / "apt" / "dataset" / "ordered_timestamp_FCI_dataset_final_30000.csv"

CORRELATION_TIME = timedelta(days=7)

obs_map = {
    "disguised_exe_alert": "S0", "file_hash_alert": "S0", "domain_alert": "S0", "email_attachment_alert": "S0",
    "unauth_file_registry_alert": "S1", "dll_hijack_alert": "S1", "powershell_exe_alert": "S1",  "backdoor_alert": "S1",
    "log_tamper_alert": "S2", "obfuscated_call_alert": "S2", "lolbins_alert": "S2", "process_injection_alert": "S2",
    "brute_force_alert": "S3", "credential_dump_alert": "S3",
    "pass_hash_alert": "S4", "wmi_alert": "S4", "rdp_alert": "S4",
    "large_file_access_alert": "S5", "compressed_encrypted_data_alert": "S5", "data_stage_alert": "S5",
    "smtp_alert": "S6", "dns_tunnel_alert": "S6", "tor_alert": "S6",
    "binary_modify_alert": "S7",
}

def expand_correlation_first_window(corr_df: pd.DataFrame,
                                    alerts_df: pd.DataFrame,
                                    output_file: str = OUTPUT_FILE) -> pd.DataFrame:

    step_cols = ["S0_id", "S1_id", "S2_id", "S3_id", "S4_id", "S5_id", "S6_id", "S7_id"]
    out_rows = []

    alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"])

    for idx, row in corr_df.iterrows():
        # first_alert_id = row.get("S0_id")
        # if pd.isna(first_alert_id) or first_alert_id == "":
        #     continue

        alert_ids = []
        for c in step_cols:
            if pd.notna(row[c]):
                alert_ids.append(row[c])

        if len(alert_ids) < 1:
            continue

        cluster_alerts = []
        first_time = None
        last_time = None

        for i, alert_id in enumerate(alert_ids, start=1):
            match = alerts_df[alerts_df["alert_id"] == int(alert_id)]
            if match.empty:
                continue

            alert = match.iloc[0]
            if first_time is None:
                first_time = alert["timestamp"]
            last_time = alert["timestamp"]

            step = obs_map.get(alert["alert_type"], "")
            out_rows.append({
                "alert_id": alert_id,
                "alert_type": alert["alert_type"],
                "timestamp": alert["timestamp"],
                "src_ip": alert["src_ip"],
                "src_port": alert["src_port"],
                "src_os": alert["src_os"],
                "src_mac": alert["src_mac"],
                "dst_ip": alert["dst_ip"],
                "dst_port": alert["dst_port"],
                "dst_os": alert["dst_os"],
                "dst_mac": alert["dst_mac"],
                "infected_host": alert["infected_host"],
                "stage": step
            })
            cluster_alerts.append(alert)

        if not cluster_alerts:
            continue

        full = len(alert_ids) == 8
        last_alert = cluster_alerts[-1]
        last_type = last_alert["alert_type"]
        special_alerts = {"powershell_exe_alert", "backdoor_alert", "binary_modify_alert"}

        has_special_alert = any(
            alert["alert_type"] in special_alerts
            for alert in cluster_alerts
        )

        add_nc = (not full and last_type != "binary_modify_alert") or (has_special_alert and len(alert_ids) <2)

        if add_nc and first_time is not None:
            nc_time = first_time + CORRELATION_TIME
            if last_time and nc_time <= last_time:
                nc_time = last_time + timedelta(seconds=1)

            out_rows.append({
                "alert_id": last_alert["alert_id"]+1,
                "alert_type": "nc_alert",
                "timestamp": nc_time,
                "src_ip": "",
                "src_port": "",
                "src_os": "",
                "src_mac": "",
                "dst_ip": "",
                "dst_port": "",
                "dst_os": "",
                "dst_mac": "",
                "infected_host": "",
                "stage": "S8"
            })

    df = pd.DataFrame(out_rows)

    if df.empty:
        print("No valid clusters found after filtering.")
        return df

    # Convert timestamp to Unix time (int)
    df["timestamp"] = df["timestamp"].apply(lambda t: int(pd.Timestamp(t).timestamp()))
    df.insert(0, "row_id", range(1, len(df) + 1))

    # Reorder columns
    df = df[[
        "row_id", "alert_id", "alert_type", "timestamp",
        "src_ip", "src_port", "src_os", "src_mac", "dst_ip", "dst_port", "dst_os", "dst_mac", "infected_host", "stage"
    ]]

    df.to_csv(output_file, index=False)
    print(f"Expanded dataset saved to '{output_file}' ({len(df)} alerts).")
    return df

if __name__ == "__main__":
    corr_df = pd.read_csv(CORR_FILE)
    alerts_df = pd.read_csv(ALERTS_FILE, parse_dates=["timestamp"])
    expand_correlation_first_window(corr_df, alerts_df, OUTPUT_FILE)
