# PS3 Tripwire – Network Intrusion Detection Lab

## 1. Project Overview

PS3 Tripwire is an isolated Docker-based network security lab for simulating selected network attacks, detecting suspicious activity, and presenting security evidence through a dashboard.

The lab covers four attack categories:

1. Network service discovery / port scanning using Nmap.
2. SSH password-guessing attempts.
3. SMB administrative-share access attempts using the emulated `ADMIN$` share.
4. HTTP web content discovery using FFUF.

Suricata inspects network traffic using custom rules. A Python script analyses the victim's SSH authentication log because the contents of SSH authentication are encrypted while travelling over the network. A Streamlit dashboard presents detection evidence and live monitoring information.

> **Detection note:** The Suricata SSH rule, if included in `rules/custom.rules`, identifies repeated TCP connection attempts to port 22. It does not prove that passwords failed. Actual failed SSH authentication is detected by the Python log-analysis script.

## 2. Architecture

| Container / component | Role |
|---|---|
| `lab-client` | Attacker container used to run Nmap, SSH attempts, SMB access attempts, and FFUF. |
| `lab-victim` | Target server providing SSH and Samba services; its authentication log is used by the SSH detector. |
| `lab-web` | Nginx web target used for HTTP/FFUF testing. |
| `lab-monitor` | Network utility container used for monitoring and troubleshooting. |
| `ps3-live-suricata` | Additional live Suricata sensor container; it shares the `lab-client` network namespace. |
| Streamlit dashboard | Displays alert evidence, MITRE ATT&CK mapping, and live monitoring data. |

The main lab containers are connected through the Docker Compose network defined in `configuration/docker-compose.yml`.

## 3. Project Structure

```text
PS3-Tripwire-Submission/
├── README.md
├── SHA256SUMS
├── configuration/
│   ├── docker-compose.yml
│   ├── web-words.txt
│   └── victim/
│       └── Dockerfile
├── dashboard/
│   └── app.py
├── logs/
│   ├── admin-eve.json
│   ├── attack-eve.json
│   ├── baseline-eve.json
│   ├── ssh-benign-auth.log
│   └── ssh-bruteforce-auth.log
├── pcaps/
│   ├── admin-test.pcap
│   ├── ps3-benign-baseline-10min.pcap
│   ├── ps3-benign-baseline-ssh.pcap
│   └── ps3-traffic.pcap
├── report/
│   ├── detection-report.md
│   └── detection-results.csv
├── rules/
│   └── custom.rules
└── scripts/
    └── detect_ssh_bruteforce.py
```

The exact files present may differ if the submission has been updated. The live dashboard working directory may also contain `PS3-Dashboard/live-logs/` for current runtime logs; those files are not necessarily part of the packaged evidence.

## 4. Technologies Used

- Docker and Docker Compose – isolated lab environment.
- Suricata – network intrusion detection and custom rule matching.
- Python – SSH authentication-log analysis.
- Streamlit – monitoring dashboard.
- Nmap – network and port scanning simulation.
- Hydra / SSH client tools – SSH password-guessing simulation.
- Samba / `smbclient` – SMB share-access simulation.
- FFUF – HTTP content-discovery simulation.
- PCAP and EVE JSON logs – traffic and detection evidence.

## 5. Detection Rules

The custom Suricata rules are stored in:

```text
rules/custom.rules
```

| SID | Detection | Port / protocol indicator | MITRE ATT&CK mapping |
|---|---|---|---|
| `1001001` | Possible port scan | TCP SYN activity | T1046 – Network Service Discovery |
| `1001002` | Possible SSH password guessing connection activity, if present | TCP destination port 22 | T1110.001 – Password Guessing |
| `1001003` | SMB `ADMIN$` string indicator | TCP destination port 445 | T1021.002 – SMB/Windows Admin Shares |
| `1001004` | FFUF user-agent indicator | TCP destination port 80 | T1595.003 – Wordlist Scanning |

The rules are indicators, not perfect proof of malicious intent. For example, a match for `ADMIN$` is a content indicator and does not by itself prove a successful share login. The FFUF rule detects the matching user-agent string and may miss scans that change that identifier or use HTTPS.

### SSH authentication analysis

The Python detector is located at:

```text
scripts/detect_ssh_bruteforce.py
```

It reads SSH authentication log entries, groups failed-login events by source IP, and checks whether the configured threshold of five failures occurs within a 60-second window. This provides authentication-level evidence that cannot normally be read from encrypted SSH payloads by a network sensor.

## 6. Setup and Start the Lab

Run these commands from the project root in WSL Ubuntu. Confirm the Compose file path and service names in your copy before starting.

```bash
cd ~/hackathon/docker-network-lab
```

Start the lab services:

```bash
docker compose -f PS3-Tripwire-Submission/configuration/docker-compose.yml up -d --build
```

Check running containers:

```bash
docker ps
```

Check the lab network and container addresses:

```bash
docker network ls
docker inspect -f '{{.Name}} - {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $(docker ps -q)
```

## 7. Simulate the Attack Categories

Only run these tests inside the isolated lab that you own or are authorised to test.

### 7.1 Nmap port scan

```bash
docker exec lab-client nmap -sS -p 1-1000 -T3 victim
```

### 7.2 SSH password-guessing simulation

The following makes a small number of deliberately incorrect login attempts against the lab victim:

```bash
docker exec lab-client sh -c '
for i in 1 2 3 4 5 6; do
  sshpass -p "WrongPassword123!" ssh \
    -o StrictHostKeyChecking=no \
    -o ConnectTimeout=3 \
    labuser@victim "exit" 2>/dev/null
done
'
```

Run the Python log detector against the collected authentication log:

```bash
python3 PS3-Tripwire-Submission/scripts/detect_ssh_bruteforce.py \
  PS3-Dashboard/live-logs/auth-live.log
```

The exact log path depends on how the live log collector has been started. A saved test log can be used instead:

```bash
python3 PS3-Tripwire-Submission/scripts/detect_ssh_bruteforce.py \
  PS3-Tripwire-Submission/logs/ssh-bruteforce-auth.log
```

### 7.3 SMB `ADMIN$` share access

```bash
docker exec lab-client smbclient \
  '//victim/ADMIN$' -U 'labuser%LabPass123!' -c 'ls'
```

**Note:** The lab's `ADMIN$` share is an emulated Samba share, not a native Windows administrative share.

### 7.4 FFUF web content discovery

```bash
docker exec lab-client sh -c \
  'ffuf -u http://web/FUZZ -w /tmp/web-words.txt -s'
```

Ensure the wordlist exists at the path used inside the attacker container before running the command.

## 8. Validate Suricata Rules

From the project root, test the rule file syntax using a Suricata installation that supports the command:

```bash
sudo suricata -T -S PS3-Tripwire-Submission/rules/custom.rules
```

Review the output. A successful configuration test should report that the rules/configuration loaded without errors. Re-run this test whenever the rule file is changed.

## 9. Dashboard

The dashboard source included in the submission is:

```text
dashboard/app.py
```

The working dashboard may be launched from the separate project folder, depending on the current setup:

```bash
cd ~/hackathon/docker-network-lab/PS3-Dashboard
streamlit run app.py --server.port 8502
```

Open the dashboard in a browser:

```text
http://localhost:8502
```

The dashboard includes project overview, alert evidence, MITRE ATT&CK mapping, and live monitoring views. Live monitoring depends on the relevant Suricata and SSH log files being written to the configured log directory.

## 10. Evidence and Evaluation

The submission contains detection reports, result tables, EVE JSON logs, authentication logs, and packet captures. Use these to demonstrate:

- The attack traffic or authentication activity was generated in the isolated lab.
- The relevant detector produced an alert or recorded evidence.
- The benign baseline was analysed to assess false positives.
- Detection logic and ATT&CK mappings are documented.

Do not claim that every attack is detected by Suricata alone. SSH failed-password detection is performed by the Python host-log detector; the Suricata SSH rule, if enabled, only observes connection activity.

## 11. Stop the Lab

Stop the Compose services:

```bash
docker compose -f PS3-Tripwire-Submission/configuration/docker-compose.yml down
```

If the additional live Suricata container is still running, stop and remove it separately:

```bash
docker rm -f ps3-live-suricata
```

## 12. Important File Locations

| Purpose | File |
|---|---|
| Suricata rules | `rules/custom.rules` |
| SSH log detector | `scripts/detect_ssh_bruteforce.py` |
| Dashboard | `dashboard/app.py` |
| Detection report | `report/detection-report.md` |
| Detection results | `report/detection-results.csv` |
| Docker Compose | `configuration/docker-compose.yml` |
| Integrity checksums | `SHA256SUMS` |

---

**Project:** PS3 Tripwire – Network Intrusion Detection Lab  
**Purpose:** Educational defensive security testing in an isolated Docker environment.
