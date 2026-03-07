import pandas as pd
from datetime import timedelta, datetime
from config.constants import FilePaths

size = FilePaths.FILE_SIZE  # File size
CORR_FILE = FilePaths.FOLDER_PATH / f"correlation_dataset_{size}.csv"
ALERTS_FILE = FilePaths.FOLDER_PATH / f"dataset_generated_{size}.csv"
OUTPUT_FILE = FilePaths.FOLDER_PATH / f"ordered_timestamp_FCI_dataset_final_{size}.csv"
if not OUTPUT_FILE.exists():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)  # create folders if needed
    OUTPUT_FILE.touch()  # creates empty file
    print(f"File created: {OUTPUT_FILE}")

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
    stages = ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7"]
    stages_id = ["S0_id", "S1_id", "S2_id", "S3_id", "S4_id", "S5_id", "S6_id", "S7_id"]
    total_alerts = []

    for idx, row in corr_df.iterrows():
        alerts = []
        for i in range(len(stages)):
            value = row[stages[i]]
            # print(type(value), value)
            if pd.isna(value) or value == '':
                continue
            else:
                match = (alerts_df[alerts_df["alert_id"] == int(row[stages_id[i]])]).iloc[0]
                alert = {"alert_id": row[stages_id[i]], "alert_type": match["alert_type"], "timestamp": match["timestamp"], "src_ip": match["src_ip"],
                         "src_port": match["src_port"], "src_os": match["src_os"], "src_mac": match["src_mac"],
                         "dst_ip": match["dst_ip"], "dst_port": match["dst_port"], "dst_os": match["dst_os"],
                         "dst_mac": match["dst_mac"], "infected_host": match["infected_host"], "stage": match["stage"]}
                alerts.append(alert)

        full = len(alerts) == 8
        first_alert = alerts[0]
        last_alert = alerts[-1]

        nc_time = last_alert["timestamp"] + timedelta(seconds=1)

        # special_alerts = {"powershell_exe_alert", "backdoor_alert", "binary_modify_alert"}

        # has_special_alert = any(
        #     alert["alert_type"] in special_alerts
        #     for alert in alerts
        # )
        # add_nc = (not full and not has_special_alert)
        # add_S7 = False
        #
        # alert_types = {alert["alert_type"] for alert in alerts}
        # if (
        #         not full
        #         and "binary_modify_alert" not in alert_types
        #         and (
        #         "powershell_exe_alert" in alert_types
        #         or "backdoor_alert" in alert_types
        # )
        # ):
        #     add_S7 = True


        # if add_S7:
        #     alerts.append({
        #         "alert_id": last_alert["alert_id"] + 1,
        #         "alert_type": "powershell_exe_alert" if "powershell_exe_alert" in alert_types else "backdoor_alert",
        #         "timestamp": nc_time,
        #         "src_ip": last_alert["src_ip"],
        #         "src_port": last_alert["src_port"],
        #         "src_os": last_alert["src_os"],
        #         "src_mac": last_alert["src_mac"],
        #         "dst_ip": last_alert["dst_ip"],
        #         "dst_port": last_alert["dst_port"],
        #         "dst_os": last_alert["dst_os"],
        #         "dst_mac": last_alert["dst_mac"],
        #         "infected_host": last_alert["infected_host"],
        #         "stage": "S7"
        #     })

        if not full:
            alerts.append({
                # "alert_id": last_alert["alert_id"]+2 if add_S7 else last_alert["alert_id"]+1 ,
                "alert_id": last_alert["alert_id"] + 1 ,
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
                "stage": 8
            })
        total_alerts.append(alerts)

    flat_alerts = []

    for alert_group in total_alerts:
        flat_alerts.extend(alert_group)

    df = pd.DataFrame(flat_alerts)

    if df.empty:
        print("No valid clusters found after filtering.")
        return df

    # Convert timestamp to Unix time (int)
    df["timestamp"] = df["timestamp"].apply(lambda t: int(pd.Timestamp(t).timestamp()))
    df.insert(0, "row_id", range(1, len(df) + 1))

    # Reorder columns
    # print(df.head())
    df = df[[
        "row_id", "alert_id", "alert_type", "timestamp",
        "src_ip", "src_port", "src_os", "src_mac", "dst_ip", "dst_port", "dst_os", "dst_mac", "infected_host", "stage"
    ]]

    df.to_csv(output_file, index=False)
    print(f"Expanded dataset saved to '{output_file}' ({len(df)} alerts).")
    return df

if __name__ == "__main__":
    corr_df = pd.read_csv(CORR_FILE)
    stage_columns = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7']
    corr_df = corr_df.dropna(subset=stage_columns, how='all')

    alerts_df = pd.read_csv(ALERTS_FILE, parse_dates=["timestamp"])
    expand_correlation_first_window(corr_df, alerts_df, OUTPUT_FILE)
