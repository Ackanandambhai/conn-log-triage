"""
===============================================================================
Title       : Zeek Network Log Analyzer
Author      : ANAND KUMAR
Date        : 2026
Version     : 1.0

Description :
-------------
This script is part of the Linux Network Log Analyzer pipeline.

Pipeline Architecture:
PCAP → Zeek Network Monitor → Zeek Logs → Python Analysis → Security Reports

The script parses Zeek connection logs (conn.log) and performs
network security analysis to detect suspicious behaviors such as:

    • Long duration connections (possible data exfiltration)
    • Port scanning
    • IP scanning
    • Connections to suspicious ports
    • High traffic sources (top talkers)

The script automatically generates multiple security reports
in CSV format and a human-readable security summary.

Reports are saved in the project's reports directory.

Directory Structure Used:
--------------------------
Linux-network-log-analyzer/
│
├── notebooks
│   └── analyze_logs.py
│
├── zeek_logs
│   └── conn.log
│
└── reports
    └── generated security reports


Libraries Used:
---------------
pandas
    Used for data manipulation, aggregation, and analysis.

os
    Used for file system operations and path handling.

datetime
    Used to record the report generation timestamp.


Functions Used:
---------------
read_zeek_log(path)
    Parses Zeek TSV log files and converts them into
    a Pandas DataFrame for further analysis.


Variables Used:
---------------
LOG_DIR
    Path to Zeek log directory.

REPORT_DIR
    Path where generated reports are stored.

conn
    DataFrame containing parsed Zeek connection logs.

long_connections
    DataFrame containing connections with duration > 1 hour.

port_scan
    Summary table identifying possible port scanning sources.

ip_scan
    Summary table identifying possible host scanning sources.

top_talkers
    Hosts generating the highest network traffic.

suspicious_connections
    Connections using suspicious ports.

longest_connections
    Top 10 longest connections detected.


Security Use Cases:
-------------------
• SOC log analysis
• Network forensic investigation
• Threat hunting
• Incident response

===============================================================================
"""

# Import required libraries
import pandas as pd
import os
from datetime import datetime


# -----------------------------------------------------------------------------
# Configuration Section
# -----------------------------------------------------------------------------

# Directory containing Zeek logs
LOG_DIR = "../zeek_logs"

# Directory where reports will be stored
REPORT_DIR = "../reports"

# Ensure report directory exists
os.makedirs(REPORT_DIR, exist_ok=True)


# -----------------------------------------------------------------------------
# Function: read_zeek_log
# -----------------------------------------------------------------------------
def read_zeek_log(path):
    """
    Parses a Zeek TSV log file and converts it into a Pandas DataFrame.

    Parameters
    ----------
    path : str
        File path of the Zeek log.

    Returns
    -------
    pandas.DataFrame
        DataFrame containing parsed Zeek log data.

    Notes
    -----
    Zeek logs contain metadata lines starting with '#'.
    These lines include field definitions and comments.

    The function extracts the '#fields' header and then maps
    each log entry into a dictionary which is later converted
    into a DataFrame.
    """

    fields = []
    rows = []

    # Open Zeek log file
    with open(path) as f:

        for line in f:

            # Remove whitespace
            line = line.strip()

            # Extract field names from Zeek metadata
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue

            # Ignore metadata or empty lines
            if line.startswith("#") or not line:
                continue

            # Split Zeek TSV fields
            parts = line.split("\t")

            # Validate field length
            if len(parts) != len(fields):
                continue

            # Map field names to values
            rows.append(dict(zip(fields, parts)))

    # Convert parsed rows into Pandas DataFrame
    return pd.DataFrame(rows)


# -----------------------------------------------------------------------------
# Load Zeek Connection Logs
# -----------------------------------------------------------------------------

print("Loading Zeek conn.log...")

# Construct path to conn.log
conn_path = os.path.join(LOG_DIR, "conn.log")

# Parse Zeek log file
conn = read_zeek_log(conn_path)

print("Total connections:", len(conn))


# -----------------------------------------------------------------------------
# Data Cleaning / Type Conversion
# -----------------------------------------------------------------------------

# Convert duration column to numeric values
conn["duration"] = pd.to_numeric(conn["duration"], errors="coerce").fillna(0)

# Convert destination port column to numeric values
conn["id.resp_p"] = pd.to_numeric(conn["id.resp_p"], errors="coerce")


# -----------------------------------------------------------------------------
# Long Connection Detection
# -----------------------------------------------------------------------------

# Identify connections longer than 1 hour
conn["long_connection"] = conn["duration"] > 3600

# Extract suspicious long connections
long_connections = conn[conn["long_connection"]]


# -----------------------------------------------------------------------------
# Port Scan Detection
# -----------------------------------------------------------------------------

# Count unique destination ports contacted by each source IP
port_scan = (
    conn.groupby("id.orig_h")["id.resp_p"]
    .nunique()
    .sort_values(ascending=False)
)

# Convert to DataFrame format
port_scan = port_scan.reset_index()
port_scan.columns = ["src_ip", "unique_ports"]


# -----------------------------------------------------------------------------
# IP Scan Detection
# -----------------------------------------------------------------------------

# Count unique destination IPs contacted by each source IP
ip_scan = (
    conn.groupby("id.orig_h")["id.resp_h"]
    .nunique()
    .sort_values(ascending=False)
)

# Convert to DataFrame
ip_scan = ip_scan.reset_index()
ip_scan.columns = ["src_ip", "unique_ips"]


# -----------------------------------------------------------------------------
# Suspicious Port Detection
# -----------------------------------------------------------------------------

# Common ports used in brute force / exploitation attempts
suspicious_ports = [21, 22, 23, 445, 3389]

# Filter connections targeting suspicious ports
suspicious_connections = conn[
    conn["id.resp_p"].isin(suspicious_ports)
]


# -----------------------------------------------------------------------------
# High Traffic Source Detection (Top Talkers)
# -----------------------------------------------------------------------------

# Identify hosts generating the most connections
top_talkers = (
    conn.groupby("id.orig_h")
    .size()
    .sort_values(ascending=False)
)

# Convert to DataFrame
top_talkers = top_talkers.reset_index()
top_talkers.columns = ["src_ip", "connection_count"]


# -----------------------------------------------------------------------------
# Longest Connection Analysis
# -----------------------------------------------------------------------------

# Identify the longest network connections
longest_connections = conn.sort_values(
    "duration",
    ascending=False
).head(10)


# -----------------------------------------------------------------------------
# Save Parsed Logs
# -----------------------------------------------------------------------------

conn.to_csv(
    os.path.join(REPORT_DIR, "parsed_conn_log.csv"),
    index=False
)


# -----------------------------------------------------------------------------
# Save Threat Analysis Reports
# -----------------------------------------------------------------------------

port_scan.to_csv(
    os.path.join(REPORT_DIR, "port_scan_summary.csv"),
    index=False
)

ip_scan.to_csv(
    os.path.join(REPORT_DIR, "ip_scan_summary.csv"),
    index=False
)

long_connections.to_csv(
    os.path.join(REPORT_DIR, "long_connections.csv"),
    index=False
)

suspicious_connections.to_csv(
    os.path.join(REPORT_DIR, "suspicious_ports.csv"),
    index=False
)

top_talkers.to_csv(
    os.path.join(REPORT_DIR, "top_talkers.csv"),
    index=False
)


# -----------------------------------------------------------------------------
# Generate Human Readable Security Report
# -----------------------------------------------------------------------------

summary_path = os.path.join(REPORT_DIR, "security_summary.txt")

with open(summary_path, "w") as f:

    f.write("Network Security Analysis Report\n")
    f.write("=================================\n\n")

    f.write(f"Generated: {datetime.now()}\n\n")

    f.write(f"Total Connections: {len(conn)}\n")
    f.write(f"Long Connections (>1 hour): {len(long_connections)}\n\n")

    f.write("Top Port Scanners\n")
    f.write(port_scan.head(10).to_string(index=False))
    f.write("\n\n")

    f.write("Top IP Scanners\n")
    f.write(ip_scan.head(10).to_string(index=False))
    f.write("\n\n")

    f.write("Top Traffic Sources\n")
    f.write(top_talkers.head(10).to_string(index=False))
    f.write("\n\n")

    f.write("Longest Connections\n")
    f.write(longest_connections.to_string(index=False))
    f.write("\n\n")


print("Analysis complete.")
print("Reports saved in reports folder.")
