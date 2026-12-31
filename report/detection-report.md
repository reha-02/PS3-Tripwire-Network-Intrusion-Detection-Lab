# PS3 – Tripwire: Detection Engineering Report

## 1. Objective

Build and test a small network intrusion detection lab using Docker, Suricata, and Python. Detect port scanning, SSH password guessing, SMB administrative-share access, and web directory fuzzing while minimizing false positives during normal activity.

## 2. Lab Environment

The Docker lab contains:
- Attacker: Alpine Linux container with Nmap, Hydra, SMB client, FFUF, and SSH tools.
- Victim: Ubuntu server running OpenSSH and Samba.
- Web server: Nginx.
- Network sensor: Suricata 8.0.3 processing packet captures.
- SSH log detector: Python script analyzing victim authentication logs.

## 3. Attack Simulations and Detection

### A. Nmap Port Scanning
- MITRE ATT&CK: T1046 – Network Service Discovery.
- Tool: Nmap.
- Detection: Suricata SYN-based rule.
- Threshold: 30 SYN packets per source within 10 seconds.
- Final attack evidence: 2 alerts in ps3-traffic.pcap.
- Evasion: Slow the scan below the threshold or distribute probes across multiple source IPs.

### B. SSH Password Guessing
- MITRE ATT&CK: T1110.001 – Password Guessing.
- Tool: Hydra.
- Simulation: Six incorrect SSH password attempts from 172.18.0.3 within approximately 3.45 seconds.
- Detection: Python script reads the victim's /var/log/auth.log and alerts on five failed logins from one source IP within 60 seconds.
- Result: One detector alert at the fifth failed login.
- Benign test: ssh-benign-auth.log produced no alert.

SSH authentication is encrypted in transit, so Suricata cannot reliably inspect failed password results from the network traffic. The final SSH detection therefore uses host authentication logs rather than a Suricata network signature.

### C. SMB ADMIN$ Share Access
- MITRE ATT&CK: T1021.002 – SMB/Windows Admin Shares.
- Tool: smbclient.
- Detection: Suricata rule matching the UTF-16LE ADMIN$ share name in SMB traffic.
- Result: One alert in admin-test.pcap.
- Lab note: ADMIN$ is an emulated administrative share configured on Samba, not a native Windows administrative share.
- Evasion: SMB encryption or a different representation of the share name can prevent a raw payload match.

### D. Web Directory Fuzzing
- MITRE ATT&CK: T1595.003 – Wordlist Scanning.
- Tool: FFUF.
- Detection: Suricata rule matching the FFUF User-Agent string.
- Result: Six alerts in ps3-traffic.pcap.
- Evasion: Change or spoof the User-Agent string.

## 4. Benign Baseline

A separate benign baseline was captured for 608.6 seconds (10 minutes and 8 seconds).

Traffic included:
- Normal SSH sessions.
- Normal SMB share listing.
- Normal HTTP requests.

Baseline statistics:
- Packets: 2,831.
- SSH packets: 714.
- SMB2 packets: 930.
- HTTP packets: 62.

Final Suricata result: zero alerts.

The SSH benign authentication log also produced zero brute-force alerts.

## 5. Final Detection Results

| Detection | Attack alerts | Benign alerts |
|---|---:|---:|
| Nmap port scan | 2 | 0 |
| SSH password guessing | 1 | 0 |
| SMB ADMIN$ access | 1 | 0 |
| FFUF web scanning | 6 | 0 |

The SMB test uses a separate PCAP, admin-test.pcap. Its result is not counted as part of the main attack capture.

## 6. Detection Rule Summary

The final Suricata rules are in rules/custom.rules.

- SID 1001001: Possible port scan – T1046.
- SID 1001003: SMB ADMIN$ access – T1021.002.
- SID 1001004: FFUF web scanning – T1595.003.

SSH detection is implemented separately in scripts/detect_ssh_bruteforce.py and maps to T1110.001.

## 7. Limitations and Evasion Considerations

- Port-scan detection relies on SYN packet volume and can miss slow or distributed scans.
- SSH detection depends on victim authentication logging, log availability, and the expected log format. Slow attempts or distributed sources can evade the threshold.
- SMB detection uses a raw UTF-16LE content match and is not a full semantic SMB protocol inspection.
- FFUF detection relies on a recognizable User-Agent and can be evaded by changing it.
- SMB ADMIN$ behavior is emulated using Samba for this lab.

## 8. Conclusion

The lab successfully demonstrated detection of all four requested attack classes. The final Suricata rules generated zero alerts on the SSH-inclusive benign baseline, while the attack PCAPs and SSH authentication logs produced the expected detections.

The submission includes rule files, scripts, attack and baseline PCAPs, Suricata EVE logs, SSH authentication evidence, and the detection results table.

---

## Live SOC Dashboard

A Streamlit-based dashboard was developed to support both evaluator demonstrations
and live monitoring of the detection lab.

### Dashboard capabilities

The dashboard contains four main sections:

1. **Overview:** Displays attack detection results, baseline comparison,
   and detection statistics.
2. **Alert Evidence:** Presents Suricata EVE alert evidence and SSH
   authentication logs.
3. **MITRE ATT&CK Mapping:** Connects each of the four simulated attack
   classes to its corresponding ATT&CK technique.
4. **Live Monitoring:** Displays live Suricata packet counters, alert
   records, and SSH authentication monitoring.

### Live detection integration

Suricata runs in the attacker's Docker network namespace and monitors
traffic on the lab interface. Its EVE JSON output is written to the
dashboard's live log directory and refreshed in the dashboard every
two seconds.

SSH authentication events are collected from the victim container's
authentication log. A Python-based detector identifies five or more
failed SSH password attempts from the same source IP within 60 seconds.
The dashboard displays recent failed attempts and raises a brute-force
alert when this threshold is reached.

### Detection methods

- Port scanning: Suricata rule, T1046.
- SSH password guessing: Python host authentication-log detector,
  T1110.001.
- SMB ADMIN$ share access: Suricata rule, T1021.002.
- FFUF web content discovery: Suricata rule, T1595.003.

### Evaluation notes and limitations

The SSH brute-force detector uses victim host authentication logs because
SSH authentication contents are encrypted in network traffic. It is
therefore a Python host-log detector rather than a Suricata or Zeek rule.

The SMB ADMIN$ share is an emulated Samba share in the Linux lab, not a
native Windows administrative share.

The live dashboard demonstrates detection and monitoring in the lab.
The saved PCAPs, EVE logs, and authentication logs provide reproducible
evidence for the submitted tests.
