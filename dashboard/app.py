import json
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path.home() / "hackathon/docker-network-lab/PS3-Tripwire-Submission"
LOGS = ROOT / "logs"
REPORT = ROOT / "report"

st.set_page_config(
    page_title="PS3 Tripwire SOC",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.stApp {background-color: #0b1220; color: #e5e7eb;}
[data-testid="stMetric"] {
    background: #172235;
    padding: 18px;
    border-radius: 10px;
    border: 1px solid #263750;
}
h1, h2, h3 {color: #60a5fa;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ PS3 TRIPWIRE SOC")
st.caption("Network Threat Detection and Security Monitoring Dashboard")

results_path = REPORT / "detection-results.csv"
results = pd.read_csv(results_path)

attack_total = int(results["Attack Alerts"].sum())
baseline_total = int(results["Baseline Alerts"].sum())

tab1, tab2, tab3, tab4 = st.tabs([
    "📊 Overview",
    "🚨 Alert Evidence",
    "🎯 MITRE ATT&CK",
    "🟢 Live Monitoring"
])

with tab1:
    st.subheader("Detection Overview")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Attack Alerts", attack_total)
    c2.metric("Baseline Alerts", baseline_total)
    c3.metric("Attack Classes", len(results))
    c4.metric("Detection Success", f"{(results['Result'] == 'Detected').sum()}/{len(results)}")

    st.divider()
    st.subheader("Attack vs Benign Baseline")

    chart_data = results[[
        "Attack Type", "Attack Alerts", "Baseline Alerts"
    ]].melt(
        id_vars="Attack Type",
        var_name="Traffic",
        value_name="Alerts"
    )

    fig = px.bar(
        chart_data,
        x="Attack Type",
        y="Alerts",
        color="Traffic",
        barmode="group",
        template="plotly_dark"
    )
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Detection Results")
    st.dataframe(results, use_container_width=True, hide_index=True)

with tab2:
    st.subheader("Suricata Alert Evidence")

    for filename in ["attack-eve.json", "admin-eve.json"]:
        path = LOGS / filename
        alerts = []

        if path.exists():
            with path.open(errors="replace") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if event.get("event_type") == "alert":
                            alert = event["alert"]
                            alerts.append({
                                "Time": event.get("timestamp", ""),
                                "Source IP": event.get("src_ip", ""),
                                "Destination IP": event.get("dest_ip", ""),
                                "Signature": alert.get("signature", ""),
                                "Severity": alert.get("severity", "")
                            })
                    except (json.JSONDecodeError, KeyError, TypeError):
                        continue

        st.markdown(f"**{filename}** — {len(alerts)} alert records")
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)
        else:
            st.info("No alert records found in this file.")

    st.divider()
    st.subheader("SSH Brute Force Evidence")

    ssh_path = LOGS / "ssh-bruteforce-auth.log"
    if ssh_path.exists():
        st.code(ssh_path.read_text(errors="replace"), language="text")

    benign_path = LOGS / "ssh-benign-auth.log"
    if benign_path.exists():
        with st.expander("View benign SSH authentication log"):
            st.code(benign_path.read_text(errors="replace"), language="text")

with tab3:
    st.subheader("MITRE ATT&CK Technique Mapping")

    technique_info = {
        "T1046": ("Network Service Discovery", "Port scanning"),
        "T1110.001": ("Password Guessing", "SSH password guessing"),
        "T1021.002": ("SMB/Windows Admin Shares", "SMB ADMIN$ access"),
        "T1595.003": ("Wordlist Scanning", "FFUF web content discovery")
    }

    for _, row in results.iterrows():
        technique = row["MITRE ATT&CK ID"]
        name, description = technique_info.get(
            technique, ("Unknown technique", "")
        )
        st.markdown(f"### {technique} — {name}")
        st.write(description)
        st.write(f"Detection: {row['Detection Rule']}")
        st.write(f"Result: {row['Result']}")
        st.divider()

st.caption("PS3 Tripwire | Evidence-based detection dashboard")


# LIVE MONITORING PANEL
with tab4:
    st.subheader("Live Suricata Monitoring")
    st.caption("Automatically refreshes every 2 seconds")

    @st.fragment(run_every="2s")
    def live_panel():
        live_path = Path.home() / "hackathon/docker-network-lab/PS3-Dashboard/live-logs/eve.json"

        alerts = []
        latest_stats = None

        if live_path.exists():
            with live_path.open(errors="replace") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if event.get("event_type") == "alert":
                            alert = event.get("alert", {})
                            alerts.append({
                                "Time": event.get("timestamp", ""),
                                "Source IP": event.get("src_ip", ""),
                                "Destination IP": event.get("dest_ip", ""),
                                "Signature": alert.get("signature", ""),
                                "Severity": alert.get("severity", "")
                            })
                        elif event.get("event_type") == "stats":
                            latest_stats = event.get("stats", {})
                    except (json.JSONDecodeError, TypeError):
                        continue

        # Read recent SSH authentication failures
        import re
        from datetime import datetime, timezone, timedelta

        auth_path = Path.home() / "hackathon/docker-network-lab/PS3-Dashboard/live-logs/auth-live.log"
        ssh_failures = []
        now = datetime.now(timezone.utc)

        if auth_path.exists():
            with auth_path.open(errors="replace") as f:
                for line in f:
                    match = re.search(
                        r"^(\S+).*Failed password for .* from (\d+\.\d+\.\d+\.\d+)",
                        line
                    )
                    if match:
                        try:
                            timestamp = datetime.fromisoformat(match.group(1))
                            if timestamp.tzinfo is None:
                                timestamp = timestamp.replace(tzinfo=timezone.utc)

                            if timedelta(0) <= now - timestamp <= timedelta(seconds=60):
                                ssh_failures.append({
                                    "Time": match.group(1),
                                    "Source IP": match.group(2),
                                    "Event": "Failed SSH password"
                                })
                        except ValueError:
                            continue

        ssh_counts = {}
        for event in ssh_failures:
            ip = event["Source IP"]
            ssh_counts[ip] = ssh_counts.get(ip, 0) + 1

        ssh_alerts = {
            ip: count for ip, count in ssh_counts.items() if count >= 5
        }

        capture = latest_stats.get("capture", {}) if latest_stats else {}
        decoder = latest_stats.get("decoder", {}) if latest_stats else {}

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Captured Packets", capture.get("kernel_packets", 0))
        c2.metric("Decoded Packets", decoder.get("pkts", 0))
        c3.metric("Suricata Alert Records", len(alerts))
        c4.metric("SSH Brute-Force Sources", len(ssh_alerts))

        st.divider()
        st.subheader("Live Suricata Alert Feed")

        if alerts:
            st.dataframe(
                pd.DataFrame(alerts[-50:][::-1]),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No live Suricata alerts recorded yet.")

        st.divider()
        st.subheader("Live SSH Authentication Monitoring")

        if ssh_alerts:
            for ip, count in ssh_alerts.items():
                st.error(
                    f"SSH BRUTE-FORCE ALERT: {ip} — "
                    f"{count} failed logins within the last 60 seconds"
                )
        elif ssh_failures:
            st.warning("SSH failures detected, but the five-attempt threshold has not been reached.")
        else:
            st.success("No recent failed SSH logins in the last 60 seconds.")

        if ssh_failures:
            st.dataframe(
                pd.DataFrame(ssh_failures[::-1]),
                use_container_width=True,
                hide_index=True
            )

    live_panel()
