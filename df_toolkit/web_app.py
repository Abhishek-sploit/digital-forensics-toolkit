import argparse
import hmac
import ipaddress
import json
import os
import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .account_export_analyzer import AccountExportAnalyzer
from .browser_analyzer import BrowserAnalyzer
from .deleted_files_analyzer import DeletedFileAnalyzer
from .device_analyzer import DeviceAnalyzer
from .log_analyzer import LogAnalyzer
from .report_generator import ReportGenerator
from .usb_analyzer import USBAnalyzer
from .utils import sha256_file


PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATE_ENV = Environment(
    loader=FileSystemLoader(PACKAGE_DIR / "templates"),
    autoescape=select_autoescape(["html", "htm", "xml"]),
)
FORM_FIELDS = (
    "case_name",
    "source",
    "account_export",
    "system",
    "ntuser",
    "chrome",
    "firefox",
    "image",
    "evtx",
    "syslog",
)


class WebState:
    def __init__(self, cases_root: str):
        self.cases_root = Path(cases_root).resolve()
        self.cases_root.mkdir(parents=True, exist_ok=True)
        self.csrf_token = secrets.token_urlsafe(32)
        self.jobs = {}
        self.lock = threading.Lock()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="df-toolkit")


def _validate_path(value: str, label: str, kind: str) -> str:
    path = Path(value).expanduser()
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symbolic link")
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"{label} cannot be accessed: {error}") from error

    if kind == "directory" and not resolved.is_dir():
        raise ValueError(f"{label} must be a directory")
    if kind == "file" and not resolved.is_file():
        raise ValueError(f"{label} must be a file")
    if kind == "export" and not (
        resolved.is_dir() or (resolved.is_file() and resolved.suffix.lower() == ".zip")
    ):
        raise ValueError(f"{label} must be a directory or ZIP archive")
    return str(resolved)


def _validate_case_output(state: WebState, paths: dict, case_dir: Path) -> None:
    evidence_roots = []
    for field in ("source", "account_export"):
        value = paths.get(field)
        if value:
            path = Path(value)
            evidence_roots.append(path if path.is_dir() else path.parent)
    for value in paths.values():
        if value and Path(value).is_file():
            evidence_roots.append(Path(value).parent)

    for evidence_root in evidence_roots:
        try:
            common = Path(os.path.commonpath([str(case_dir), str(evidence_root)]))
        except ValueError:
            continue
        if common == case_dir or common == evidence_root:
            raise ValueError(
                f"Case output directory {case_dir} overlaps evidence source {evidence_root}"
            )


def _public_job(job: dict) -> dict:
    result = {
        "id": job["id"],
        "case_name": job["case_name"],
        "status": job["status"],
        "created_at": job["created_at"],
        "error": job.get("error"),
        "summary": None,
    }
    if job["status"] == "complete":
        details = job["results"]
        result["summary"] = {
            "usb_devices": len(details["usb_devices"]),
            "browser_visits": len(details["browser_history"]),
            "device_entries": len(details["device_files"]),
            "hidden_entries": sum(item["hidden"] for item in details["device_files"]),
            "account_export_entries": len(details["account_export_files"]),
            "carved_fragments": len(details["recovered_files"]),
            "log_events": len(details["log_events"]),
        }
        result["browser_history"] = details["browser_history"][:200]
        result["hidden_entries"] = [
            item for item in details["device_files"] if item["hidden"]
        ][:200]
        result["recovered_files"] = details["recovered_files"]
        result["account_export_files"] = details["account_export_files"][:200]
        result["usb_devices"] = details["usb_devices"]
        result["collection_errors"] = details["collection_errors"]
        result["report_url"] = f"/cases/{job['id']}/report"
        result["manifest_url"] = f"/cases/{job['id']}/manifest"
    return result


def _run_collection(state: WebState, job_id: str, fields: dict) -> None:
    case_dir = state.cases_root / job_id
    recovered_dir = case_dir / "recovered"
    report_path = case_dir / "report.html"
    manifest_path = case_dir / "evidence_manifest.json"
    errors = []
    usb_data = []
    browser_data = []
    device_files = []
    account_files = []
    recovered_files = []
    log_events = []
    source_hashes = {}

    try:
        with state.lock:
            state.jobs[job_id]["status"] = "running"

        file_sources = [
            fields[name]
            for name in ("system", "ntuser", "chrome", "firefox", "image", "evtx", "syslog")
            if fields.get(name)
        ]
        if fields.get("account_export") and Path(fields["account_export"]).is_file():
            file_sources.append(fields["account_export"])
        for path in file_sources:
            try:
                source_hashes[path] = {
                    "before_analysis": sha256_file(path),
                    "after_analysis": None,
                    "unchanged": None,
                }
            except OSError as error:
                errors.append({"source": path, "error": f"Source hashing: {error}"})

        if fields.get("system"):
            try:
                usb_data = USBAnalyzer(fields["system"], fields.get("ntuser")).analyze()
            except Exception as error:
                errors.append({"source": fields["system"], "error": f"USB analysis: {error}"})

        if fields.get("source") or fields.get("chrome") or fields.get("firefox"):
            custom_paths = {}
            for source_field, custom_field in (
                ("chrome", "chrome_history"),
                ("firefox", "firefox_places"),
            ):
                if fields.get(source_field):
                    custom_paths[custom_field] = fields[source_field]
            if fields.get("source"):
                custom_paths["profile_root"] = fields["source"]
            analyzer = BrowserAnalyzer(custom_paths)
            browser_data = analyzer.analyze()
            errors.extend(analyzer.errors)

        if fields.get("source"):
            analyzer = DeviceAnalyzer(fields["source"])
            device_files = analyzer.analyze()
            errors.extend(analyzer.errors)

        if fields.get("account_export"):
            analyzer = AccountExportAnalyzer(fields["account_export"])
            account_files = analyzer.analyze()
            errors.extend(analyzer.errors)

        if fields.get("image"):
            recovered_files = DeletedFileAnalyzer(
                fields["image"], str(recovered_dir)
            ).carve()

        if fields.get("evtx") or fields.get("syslog"):
            log_events = LogAnalyzer(fields.get("evtx"), fields.get("syslog")).analyze()

        for path, hashes in source_hashes.items():
            try:
                hashes["after_analysis"] = sha256_file(path)
                hashes["unchanged"] = hashes["before_analysis"] == hashes["after_analysis"]
                if not hashes["unchanged"]:
                    errors.append(
                        {
                            "source": path,
                            "error": "Source content changed during analysis; verify the evidence copy",
                        }
                    )
            except OSError as error:
                errors.append({"source": path, "error": f"Final source hashing: {error}"})

        results = {
            "usb_devices": usb_data,
            "browser_history": browser_data,
            "device_files": device_files,
            "account_export_files": account_files,
            "recovered_files": recovered_files,
            "log_events": log_events,
            "collection_errors": errors,
        }
        ReportGenerator().generate(
            usb_data,
            browser_data,
            recovered_files,
            log_events,
            str(report_path),
            device_files,
            account_files,
            errors,
        )
        manifest = {
            "case_id": job_id,
            "case_name": fields["case_name"],
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "sources": {
                name: fields.get(name)
                for name in (
                    "source",
                    "account_export",
                    "system",
                    "ntuser",
                    "chrome",
                    "firefox",
                    "image",
                    "evtx",
                    "syslog",
                )
            },
            "source_hashes": source_hashes,
            **results,
        }
        with open(manifest_path, "w", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file, indent=2, ensure_ascii=False)
            manifest_file.write("\n")

        with state.lock:
            state.jobs[job_id]["status"] = "complete"
            state.jobs[job_id]["results"] = results
    except Exception as error:
        with state.lock:
            state.jobs[job_id]["status"] = "failed"
            state.jobs[job_id]["error"] = str(error)


def create_server(host: str = "127.0.0.1", port: int = 8765, cases_root: str | None = None):
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("The web interface must bind to a loopback address")
    except ValueError as error:
        raise ValueError("The web interface must bind to a loopback IP address") from error

    state = WebState(cases_root or str(Path.cwd() / "cases"))

    class EvidenceHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def __init__(self, server_address, request_handler):
            super().__init__(server_address, request_handler)
            self.web_state = state

        def server_close(self):
            super().server_close()
            self.web_state.executor.shutdown(wait=True, cancel_futures=True)

    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "DFToolkitLocal/1.0"

        def log_message(self, format_string, *args):
            print(f"[web] {self.address_string()} {format_string % args}")

        def _host_allowed(self) -> bool:
            host_header = self.headers.get("Host", "").lower()
            local_port = self.server.server_port
            allowed = {
                f"127.0.0.1:{local_port}",
                f"localhost:{local_port}",
                f"[::1]:{local_port}",
            }
            return host_header in allowed

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, data: dict) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8")

        def _job_id(self, path: str) -> str | None:
            parts = path.strip("/").split("/")
            if len(parts) != 2 or parts[0] != "api" or not parts[1].startswith("jobs-"):
                return None
            return None

        def do_GET(self):
            if not self._host_allowed():
                self._send_json(403, {"error": "Local requests only"})
                return

            request = urlsplit(self.path)
            if request.path == "/":
                template = TEMPLATE_ENV.get_template("web_index.html")
                body = template.render(csrf_token=state.csrf_token).encode("utf-8")
                self._send(200, body, "text/html; charset=utf-8")
                return

            parts = request.path.strip("/").split("/")
            if request.path == "/api/jobs":
                with state.lock:
                    recent_jobs = sorted(
                        state.jobs.values(),
                        key=lambda job: job["created_at"],
                        reverse=True,
                    )[:50]
                    jobs = [_public_job(job) for job in recent_jobs]
                self._send_json(200, {"jobs": jobs})
                return

            if len(parts) == 3 and parts[0] == "api" and parts[1] == "jobs":
                with state.lock:
                    job = state.jobs.get(parts[2])
                    public_job = _public_job(job) if job else None
                if public_job is None:
                    self._send_json(404, {"error": "Case not found"})
                else:
                    self._send_json(200, public_job)
                return

            if len(parts) == 3 and parts[0] == "cases":
                job_id, artifact = parts[1], parts[2]
                if artifact not in ("report", "manifest"):
                    self._send_json(404, {"error": "Not found"})
                    return
                with state.lock:
                    job = state.jobs.get(job_id)
                    complete = bool(job and job["status"] == "complete")
                if not complete:
                    self._send_json(404, {"error": "Case artifact not available"})
                    return
                artifact_path = state.cases_root / job_id / (
                    "report.html" if artifact == "report" else "evidence_manifest.json"
                )
                try:
                    body = artifact_path.read_bytes()
                except OSError:
                    self._send_json(404, {"error": "Case artifact not found"})
                    return
                content_type = "text/html; charset=utf-8" if artifact == "report" else "application/json"
                self._send(200, body, content_type)
                return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            if not self._host_allowed():
                self._send_json(403, {"error": "Local requests only"})
                return
            origin = self.headers.get("Origin", "")
            host_header = self.headers.get("Host", "")
            if origin != f"http://{host_header}":
                self._send_json(403, {"error": "Same-origin requests only"})
                return
            if self.path != "/api/jobs":
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid request length"})
                return
            if length <= 0 or length > 65536:
                self._send_json(400, {"error": "Request must be between 1 byte and 64 KiB"})
                return
            if "application/x-www-form-urlencoded" not in self.headers.get("Content-Type", ""):
                self._send_json(415, {"error": "Expected a form submission"})
                return

            try:
                payload = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                csrf_value = payload.get("csrf_token", [""])[0]
                if not hmac.compare_digest(csrf_value, state.csrf_token):
                    self._send_json(403, {"error": "Invalid form token; reload the page"})
                    return

                fields = {
                    name: payload.get(name, [""])[0].strip()
                    for name in FORM_FIELDS
                }
                fields["case_name"] = fields["case_name"] or "Forensic case"
                if not any(fields[name] for name in FORM_FIELDS[1:]):
                    self._send_json(400, {"error": "Provide at least one evidence source"})
                    return

                validators = {
                    "source": ("directory", "Evidence directory"),
                    "account_export": ("export", "Account export"),
                    "system": ("file", "SYSTEM hive"),
                    "ntuser": ("file", "NTUSER.DAT hive"),
                    "chrome": ("file", "Chrome History"),
                    "firefox": ("file", "Firefox places.sqlite"),
                    "image": ("file", "Raw disk image"),
                    "evtx": ("file", "EVTX log"),
                    "syslog": ("file", "Syslog"),
                }
                for field_name, (kind, label) in validators.items():
                    if fields[field_name]:
                        fields[field_name] = _validate_path(
                            fields[field_name], label, kind
                        )

                case_id = uuid.uuid4().hex
                case_dir = state.cases_root / case_id
                _validate_case_output(state, fields, case_dir)
                case_dir.mkdir(parents=False, exist_ok=False)
                job = {
                    "id": case_id,
                    "case_name": fields["case_name"],
                    "status": "queued",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
                with state.lock:
                    state.jobs[case_id] = job
                state.executor.submit(_run_collection, state, case_id, fields)
                self._send_json(202, {"id": case_id, "status": "queued"})
            except (UnicodeDecodeError, ValueError, OSError) as error:
                self._send_json(400, {"error": str(error)})

    server = EvidenceHTTPServer((host, port), RequestHandler)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local DF-Toolkit evidence web app")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Local web port (default: 8765)")
    parser.add_argument(
        "--cases",
        default=str(Path.cwd() / "cases"),
        help="Directory for generated case reports, manifests, and recovered copies",
    )
    args = parser.parse_args()

    server = create_server(args.host, args.port, args.cases)
    print(f"DF-Toolkit is available at http://127.0.0.1:{args.port}")
    print(f"Case outputs: {Path(args.cases).resolve()}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping DF-Toolkit web server")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
