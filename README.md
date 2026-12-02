# Sentinel – Python-Based Security Log Analyzer

Sentinel is a beginner-friendly cybersecurity project that analyzes authentication logs to identify suspicious login activity and potential brute-force attacks.

## Features

- Parses SSH authentication logs using Python and Regular Expressions.
- Identifies repeated failed login attempts.
- Detects suspicious activity using a configurable time window.
- Classifies alerts based on severity.
- Generates CSV and JSON security reports.
- Provides a Streamlit dashboard to visualize authentication activity and security alerts.

## Technology Stack

- Python
- Regular Expressions
- Pandas
- Streamlit
- CSV and JSON
- Git and GitHub

## Project Structure

```text
sentinel-security-log-analyzer/
├── data/
│   └── auth.log
├── src/
│   ├── main.py
│   └── dashboard.py
├── reports/
│   ├── security_report.csv
│   └── security_report.json
├── tests/
├── README.md
└── .gitignore
```

## How to Run

### 1. Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd sentinel-security-log-analyzer
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install streamlit pandas plotly
```

### 4. Run the log analyzer

```bash
python3 src/main.py
```

### 5. Launch the dashboard

```bash
streamlit run src/dashboard.py
```

## Detection Logic

Sentinel examines failed authentication attempts from individual IP addresses within a configurable five-minute time window.

It flags suspicious activity when the number of failed attempts reaches the configured threshold.

Alerts are classified as:
- **HIGH:** A successful login follows repeated failed attempts within the detection window.
- **MEDIUM:** Repeated failed login attempts without a subsequent successful login in that window.

## Disclaimer

This project uses synthetic authentication log data for educational and demonstration purposes. It is not a production SIEM or a real-time monitoring system.

## Future Improvements

- Automated unit testing
- Enhanced detection rules
- Interactive dashboard filters and visualizations
- Additional security event analysis
