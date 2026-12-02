# Digital Forensics Toolkit (DF-Toolkit)

DF-Toolkit is a Windows-first triage utility for analyzing evidence you are authorized to examine. It can inspect USB history from registry hives, read Chrome/Firefox history databases, inventory and hash files in a supplied directory, inventory user-provided account-export directories or ZIP files, carve a few known file types from raw images, and write an HTML report plus a JSON evidence manifest.

It does not bypass device locks, passwords, account authentication, or encryption. Live-device scanning is read-only at the file level, but it is not a forensic acquisition process: for defensible work, acquire a write-protected forensic image using an appropriate acquisition tool and analyze a verified copy. File carving is signature-based and may return incomplete fragments; it does not reconstruct the original filesystem or restore files to the source device. Recovered copies go to a separate output directory.

Account exports are inventoried and hashed without extraction. Their provider-specific contents are not yet parsed. USB hive interpretation and live-volume acquisition are Windows-specific.

## Installation

### Kali Linux

Install the system packages needed to create an isolated Python environment:

```bash
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv
```

Clone the repository and install the toolkit inside a virtual environment. This avoids modifying Kali's system-managed Python packages:

```bash
git clone https://github.com/Abhishek-sploit/digital-forensics-toolkit.git
cd digital-forensics-toolkit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e .
```

Confirm the command-line tool is installed:

```bash
df-toolkit --help
```

To start the local web workbench, run `df-toolkit-web` from the repository directory while the virtual environment is active, then open [http://127.0.0.1:8765](http://127.0.0.1:8765). The web server is loopback-only; do not expose it to a network. Kali can analyze supported evidence files and copied Windows registry hives, but Windows-specific live-volume paths and acquisition are not available on Linux.

To leave the virtual environment, run `deactivate`.

### Windows

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
```

## Collect evidence

Run one or more collectors. Use only evidence sources you are authorized to examine:

```powershell
.\.venv\Scripts\df-toolkit.exe collect `
  --source "E:\Evidence\Profile" `
  --account-export "E:\Evidence\account-export.zip" `
  --image "E:\Evidence\drive.raw" `
  --carve-output "D:\Case\recovered" `
  --chrome "E:\Evidence\Profile\AppData\Local\Google\Chrome\User Data\Default\History" `
  --report "D:\Case\report.html" `
  --manifest "D:\Case\evidence_manifest.json"
```

`collect` (also available as `full`) accepts:

- `--source`: a directory from an authorized device or acquired profile. Files are SHA-256 hashed and hidden/system entries are identified.
- `--account-export`: a user-provided directory or ZIP. ZIP members are hashed in place without extracting them.
- `--image`: a raw image for signature-based JPEG, PNG, PDF, and ZIP carving. Recovered copies are written only under `--carve-output`.
- `--system` and optional `--ntuser`: registry hives for USB history.
- `--chrome` and/or `--firefox`: browser history databases to analyze. If `--source` is a Windows user-profile root, the default Chrome and Firefox profile paths are also checked.
- `--evtx` and/or `--syslog`: log files to analyze.

The HTML report highlights hidden entries and recovered files. The JSON manifest contains the collected records and per-file hashes. Inspect any collection warnings; missing, locked, unsupported, or changing files may result in incomplete evidence.

## Local web workbench

Start the browser interface from the repository root:

```powershell
.\.venv\Scripts\df-toolkit-web.exe
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The server binds to loopback only; do not expose it through a proxy or port forward. Enter evidence paths in the case form and select **Run analysis**. The page shows case findings and links to the HTML report and JSON manifest. Case artifacts and recovered copies are stored under `.\cases\<case-id>\`; keep that directory as part of the case record. Stop the server with `Ctrl+C`.

The web app is a local analysis interface, not a forensic acquisition tool. It accepts paths on the host computer, not uploaded files, and does not sign in to accounts or bypass access controls.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
