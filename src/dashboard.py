
import streamlit as st
import pandas as pd
import os

# Page configuration
st.set_page_config(
    page_title="Sentinel Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard title
st.title("🛡️ Sentinel Security Log Analyzer")
st.caption("Authentication log monitoring and suspicious activity detection")

st.divider()

# Load security report
REPORT_FILE = "reports/security_report.csv"

if os.path.exists(REPORT_FILE):
    df = pd.read_csv(REPORT_FILE)

    # Read authentication logs
with open("data/auth.log", "r") as file:
    log_lines = file.readlines()

total_events = len(log_lines)

successful_logins = sum(
    "Accepted password" in line for line in log_lines
)

failed_logins = sum(
    "Failed password" in line for line in log_lines
)

# Calculate alert statistics
total_alerts = len(df)
high_alerts = len(df[df["severity"] == "HIGH"])
medium_alerts = len(df[df["severity"] == "MEDIUM"])

# Authentication overview
st.subheader("Authentication Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total Login Events", total_events)
col2.metric("Successful Logins", successful_logins)
col3.metric("Failed Logins", failed_logins)

# Security overview
st.subheader("Security Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total Alerts", total_alerts)
col2.metric("High Severity", high_alerts)
col3.metric("Medium Severity", medium_alerts)

    st.divider()

    # Alert table
    st.subheader("Detected Security Alerts")

    if not df.empty:
        st.dataframe(df, use_container_width=True)

        # Severity chart
        st.subheader("Alerts by Severity")

        severity_counts = df["severity"].value_counts()

        st.bar_chart(severity_counts)
    else:
        st.success("No suspicious activity detected.")

else:
    st.warning("Security report not found. Run the log analyzer first.")


