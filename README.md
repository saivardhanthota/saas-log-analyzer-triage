# SaaS Log Analyzer & Incident Triage Tool

ASP.NET Core (`.NET 10`) web application and triage dashboard for parsing operational logs, detecting failures and latency spikes, and generating Root Cause Analysis (RCA) summaries.

## Features
- **Sample Log Loader (`GET /api/sample`):** Loads sample multi-source log lines covering IIS W3C, Windows Event, SQL timeout, and SMTP relay entries.
- **Incident Triage & RCA Generator (`POST /api/analyze`):** Flags HTTP `500.19`, `503`, and `404` responses with millisecond latency tracking, alongside `[WindowsEvent]`, SQL timeout, and `[SMTP]` relay errors, assigning severity ratings, remediation actions, and a formatted RCA report.
- **Dashboard (`wwwroot/index.html`):** Displays scanned line counts, flagged incident counts, average IIS latency, incident details, and RCA output.

## Run Locally
Run `dotnet run` in the `LogAnalyzerApp` directory, open `http://localhost:5161`, click **Load Sample Incident Logs**, and click **Analyze Logs**.
