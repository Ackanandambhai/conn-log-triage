# Conn Log Triage

A lightweight Python script that parses Zeek's `conn.log` and flags basic connection-level anomalies for quick SOC triage — no packet decoding, just fast, pandas-driven analysis of connection metadata.

## Pipeline

```
PCAP → Zeek Network Monitor → conn.log → conn-log-triage → CSV/TXT reports
```

## What it flags

- **Long-duration connections** — sessions lasting over 1 hour (possible data exfiltration)
- **Port scanning** — source IPs contacting an unusually high number of unique destination ports
- **IP/host scanning** — source IPs contacting an unusually high number of unique destination hosts
- **Suspicious-port traffic** — connections to commonly abused ports (21, 22, 23, 445, 3389)
- **Top talkers** — hosts generating the most traffic

## Current scope

This tool currently parses **`conn.log` only**. The `zeek_logs/` folder also contains other Zeek logs (`dns.log`, `http.log`, `ssl.log`, `kerberos.log`, etc.) that are **not yet analyzed** — they're included as raw data for future expansion, not because the script uses them today.

## Project structure

```
conn-log-triage/
├── notebooks/
│   └── analyze_logs.py       # Main analysis script (parses conn.log)
├── zeek_logs/                # Raw Zeek log files (only conn.log is currently used)
├── pcaps/                    # Sample packet captures (source data for Zeek)
├── reports/                  # Generated CSV/TXT triage reports
└── conn-log-triage.pages     # Project write-up (Apple Pages)
```

## Requirements

```
pandas
```

## Usage

```bash
pip install -r requirements.txt
python notebooks/analyze_logs.py
```

Reports are written to the `reports/` directory as CSV files plus a human-readable `security_summary.txt`.

## Roadmap

- Extend analysis to `dns.log`, `http.log`, and `ssl.log` for cross-log correlation
- Add configurable thresholds (currently hardcoded: 1hr duration, fixed port list)
- Add automated PCAP → Zeek log generation step

## Author

Anand Kumar
