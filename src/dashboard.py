
import streamlit as st
import pandas as pd
import os
import re

# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="Sentinel Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("Sentinel Security Log Analyzer")
st.caption("Authentication monitoring and suspicious activity detection")

st.divider()

# ---------------- FILE PATHS ----------------

LOG_FILE = "data/auth.log"
REPORT_FILE = "reports/security_report.csv"

# ---------------- LOAD AUTHENTICATION LOGS ----------------

if not os.path.exists(LOG_FILE):
    st.error("Authentication log file not found.")
    st.stop()

with open(LOG_FILE, "r") as file:
    log_lines = file.readlines()

total_events = len(log_lines)

successful_logins = sum(
    "Accepted password" in line
    for line in log_lines
)

failed_logins = sum(
    "Failed password" in line
    for line in log_lines
)

# ---------------- FAILED LOGIN ANALYSIS ----------------

failed_ip_counts = {}

for line in log_lines:
    if "Failed password" in line:
        match = re.search(r"from ([\d.]+)", line)

        if match:
            ip = match.group(1)

            failed_ip_counts[ip] = (
                failed_ip_counts.get(ip, 0) + 1
            )

# ---------------- AUTHENTICATION OVERVIEW ----------------

st.subheader("Authentication Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total Login Events", total_events)
col2.metric("Successful Logins", successful_logins)
col3.metric("Failed Logins", failed_logins)

st.subheader("Login Activity Breakdown")

activity_df = pd.DataFrame({
    "Login Status": ["Successful", "Failed"],
    "Count": [successful_logins, failed_logins]
})

st.bar_chart(activity_df.set_index("Login Status"))

st.divider()

# ---------------- SECURITY OVERVIEW ----------------

st.subheader("Security Overview")

if os.path.exists(REPORT_FILE):

    df = pd.read_csv(REPORT_FILE)

    total_alerts = len(df)

    high_alerts = len(
        df[df["severity"] == "HIGH"]
    )

    medium_alerts = len(
        df[df["severity"] == "MEDIUM"]
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Alerts", total_alerts)
    col2.metric("High Severity", high_alerts)
    col3.metric("Medium Severity", medium_alerts)

    # Alert severity chart
    st.subheader("Alerts by Severity")

    if not df.empty:

        severity_counts = df["severity"].value_counts()

        st.bar_chart(severity_counts)

        # Alert filtering
        st.subheader("Detected Security Alerts")

        severity_options = ["All"] + sorted(
            df["severity"].dropna().unique().tolist()
        )

        selected_severity = st.selectbox(
            "Filter alerts by severity",
            severity_options
        )

        if selected_severity == "All":
            filtered_df = df
        else:
            filtered_df = df[
                df["severity"] == selected_severity
            ]

        st.dataframe(filtered_df, width="stretch")

    else:
        st.success("No suspicious activity detected.")

else:
    st.warning(
        "Security report not found. "
        "Run python3 src/main.py first."
    )

st.divider()

# ---------------- FAILED LOGIN ATTEMPTS BY IP ----------------

st.subheader("Failed Login Attempts by IP Address")

if failed_ip_counts:

    ip_df = pd.DataFrame(
        list(failed_ip_counts.items()),
        columns=["IP Address", "Failed Attempts"]
    )

    ip_df = ip_df.sort_values(
        by="Failed Attempts",
        ascending=False
    )

    st.bar_chart(
        ip_df.set_index("IP Address")
    )

    st.dataframe(ip_df, width="stretch")

else:
    st.success("No failed login attempts found.")

st.divider()

st.caption(
    "Sentinel | Python-Based Security Log Analyzer | "
    "Educational Project"
)


