# Digital Forensics Toolkit (DF-Toolkit)

A production-ready, cross-platform digital forensics triage tool to extract critical system artifacts, analyze system logs, scan for deleted files using low-level file carving, and generate an interactive HTML evidence dashboard.

## Architecture Matrix
- **Data Integrity Engine**: Simultaneous MD5/SHA-256 chunked validation hashing.
- **USB Analyzer**: Windows Registry hardware footprint parser with platform-agnostic simulation maps.
- **Browser Forensics**: Lock-evasive Chromium profile SQLite extraction engine.
- **Log Processor**: High-performance regular expression pattern matching for authentication anomalies.
- **File Carver**: Low-level binary file signature recovery engine (JPEG, PNG, PDF).

## Installation
```bash
pip install -r requirements.txt
pip install -e .