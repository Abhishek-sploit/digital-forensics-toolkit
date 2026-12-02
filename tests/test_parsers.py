import os
import json
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.error
import urllib.request
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

from df_toolkit.account_export_analyzer import AccountExportAnalyzer
from df_toolkit.browser_analyzer import BrowserAnalyzer
from df_toolkit.deleted_files_analyzer import DeletedFileAnalyzer
from df_toolkit.device_analyzer import DeviceAnalyzer
from df_toolkit.main import main
from df_toolkit.report_generator import ReportGenerator
from df_toolkit.usb_analyzer import USBAnalyzer
from df_toolkit.web_app import create_server
from df_toolkit.utils import sha256_hash, webkit_timestamp_to_datetime


class TestUtils(unittest.TestCase):
    def test_sha256(self):
        self.assertEqual(
            sha256_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )

    def test_webkit_ts(self):
        # WebKit timestamps are microseconds since 1601-01-01 UTC.
        dt = webkit_timestamp_to_datetime(13181133223000000)
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2018)
        self.assertEqual(dt.month, 9)
        self.assertEqual(dt.day, 11)


class TestReportGenerator(unittest.TestCase):
    def test_generates_report_and_escapes_html(self):
        with tempfile.TemporaryDirectory() as output_dir:
            output_path = os.path.join(output_dir, "report.html")
            ReportGenerator().generate(
                [],
                [
                    {
                        "browser": "Chrome",
                        "url": "https://example.com",
                        "title": "<script>alert(1)</script>",
                        "visit_time": "now",
                    }
                ],
                [],
                [],
                output_path,
            )

            with open(output_path, encoding="utf-8") as report:
                html = report.read()

            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)


class TestEvidenceSources(unittest.TestCase):
    def test_usb_analysis_selects_active_offline_control_set(self):
        select_key = SimpleNamespace(
            value=lambda name: SimpleNamespace(value=lambda: 2)
        )
        usb_key = SimpleNamespace(subkeys=lambda: [])
        system = SimpleNamespace(
            open=lambda path: {
                "Select": select_key,
                "ControlSet002\\Enum\\USBSTOR": usb_key,
            }[path]
        )
        fake_registry = SimpleNamespace(
            Registry=lambda path: system,
            RegistryKeyNotFoundException=KeyError,
            RegistryValueNotFoundException=LookupError,
        )

        with patch("df_toolkit.usb_analyzer.Registry", fake_registry):
            devices = USBAnalyzer("SYSTEM").analyze()

        self.assertEqual(devices, [])

    def test_web_app_collects_local_case_and_serves_report(self):
        with tempfile.TemporaryDirectory() as work_dir:
            source = os.path.join(work_dir, "evidence")
            os.makedirs(os.path.join(source, ".hidden"))
            with open(os.path.join(source, ".hidden", "note.txt"), "w", encoding="utf-8") as evidence:
                evidence.write("web case")

            server = create_server(port=0, cases_root=os.path.join(work_dir, "cases"))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{server.server_port}"
            try:
                with urllib.request.urlopen(base_url) as response:
                    page = response.read().decode("utf-8")
                token = re.search(
                    r'name="csrf_token" value="([^"]+)"', page
                ).group(1)
                payload = urllib.parse.urlencode(
                    {"csrf_token": token, "case_name": "Web test", "source": source}
                ).encode("utf-8")
                request = urllib.request.Request(
                    f"{base_url}/api/jobs",
                    data=payload,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Origin": base_url,
                    },
                )
                with urllib.request.urlopen(request) as response:
                    job_id = json.load(response)["id"]

                for _ in range(100):
                    with urllib.request.urlopen(f"{base_url}/api/jobs/{job_id}") as response:
                        job = json.load(response)
                    if job["status"] in ("complete", "failed"):
                        break
                    time.sleep(0.05)

                self.assertEqual(job["status"], "complete", job.get("error"))
                self.assertEqual(job["summary"]["hidden_entries"], 2)
                with urllib.request.urlopen(f"{base_url}/api/jobs") as response:
                    recent_jobs = json.load(response)["jobs"]
                self.assertEqual(len(recent_jobs), 1)
                self.assertEqual(recent_jobs[0]["id"], job_id)
                self.assertEqual(recent_jobs[0]["summary"]["hidden_entries"], 2)
                with urllib.request.urlopen(f"{base_url}{job['report_url']}") as response:
                    report = response.read().decode("utf-8")
                self.assertIn(".hidden", report)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_web_server_rejects_non_loopback_bind(self):
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", cases_root=tempfile.gettempdir())

    def test_device_inventory_hashes_files_and_marks_hidden_paths(self):
        with tempfile.TemporaryDirectory() as source:
            hidden_directory = os.path.join(source, ".hidden")
            os.makedirs(hidden_directory)
            hidden_file = os.path.join(hidden_directory, "evidence.txt")
            with open(hidden_file, "wb") as evidence:
                evidence.write(b"evidence")

            analyzer = DeviceAnalyzer(source)
            entries = analyzer.analyze()

            hidden_entries = [entry for entry in entries if entry["hidden"]]
            self.assertEqual(len(hidden_entries), 2)
            file_entry = next(entry for entry in hidden_entries if entry["type"] == "file")
            self.assertEqual(file_entry["sha256"], sha256_hash(b"evidence"))
            self.assertEqual(analyzer.errors, [])

    def test_account_zip_is_hashed_without_extracting(self):
        with tempfile.TemporaryDirectory() as work_dir:
            archive_path = os.path.join(work_dir, "export.zip")
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("account/data.json", '{"activity": []}')

            entries = AccountExportAnalyzer(archive_path).analyze()

            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["path"], "account/data.json")
            self.assertEqual(entries[0]["sha256"], sha256_hash(b'{"activity": []}'))
            self.assertEqual(os.listdir(work_dir), ["export.zip"])

    def test_carving_preserves_source_and_does_not_overwrite_recoveries(self):
        with tempfile.TemporaryDirectory() as work_dir:
            image_path = os.path.join(work_dir, "image.raw")
            image_data = b"prefix\xff\xd8\xffphoto\xff\xd9suffix"
            with open(image_path, "wb") as image:
                image.write(image_data)
            output_dir = os.path.join(work_dir, "recovered")

            first = DeletedFileAnalyzer(image_path, output_dir).carve()
            second = DeletedFileAnalyzer(image_path, output_dir).carve()

            self.assertEqual(len(first), 1)
            self.assertEqual(len(second), 1)
            self.assertNotEqual(first[0]["path"], second[0]["path"])
            with open(image_path, "rb") as image:
                self.assertEqual(image.read(), image_data)


class TestFullAnalysis(unittest.TestCase):
    def test_generates_report_from_synthetic_evidence(self):
        with tempfile.TemporaryDirectory() as work_dir:
            history_path = os.path.join(work_dir, "History")
            connection = sqlite3.connect(history_path)
            connection.executescript(
                """
                CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
                CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
                INSERT INTO urls VALUES (1, 'https://example.com', 'Example page');
                INSERT INTO visits VALUES (1, 1, 13181133223000000);
                """
            )
            connection.close()

            image_path = os.path.join(work_dir, "image.raw")
            with open(image_path, "wb") as image:
                image.write(
                    b"noise"
                    + b"\x89PNG\r\n\x1a\n"
                    + b"payload"
                    + b"\x00\x00\x00\x00IEND\xaeB`\x82"
                )

            syslog_path = os.path.join(work_dir, "syslog")
            with open(syslog_path, "w", encoding="utf-8") as syslog:
                syslog.write("Sep 11 09:00:00 host sshd[123]: Accepted test login\n")

            profile_root = os.path.join(work_dir, "profile")
            os.makedirs(os.path.join(profile_root, ".hidden"))
            with open(os.path.join(profile_root, ".hidden", "note.txt"), "w", encoding="utf-8") as hidden:
                hidden.write("hidden evidence")

            account_export_path = os.path.join(work_dir, "account-export.zip")
            with zipfile.ZipFile(account_export_path, "w") as archive:
                archive.writestr("account/activity.json", '{"event": "test"}')

            report_path = os.path.join(work_dir, "report.html")
            manifest_path = os.path.join(work_dir, "manifest.json")
            arguments = [
                "df-toolkit",
                "collect",
                "--source",
                profile_root,
                "--account-export",
                account_export_path,
                "--chrome",
                history_path,
                "--image",
                image_path,
                "--carve-output",
                os.path.join(work_dir, "recovered"),
                "--syslog",
                syslog_path,
                "--report",
                report_path,
                "--manifest",
                manifest_path,
            ]
            with patch.object(sys, "argv", arguments), patch.object(
                BrowserAnalyzer, "_find_firefox_profile", return_value=None
            ):
                main()

            with open(report_path, encoding="utf-8") as report:
                html = report.read()

            self.assertIn("Example page", html)
            self.assertIn("Accepted test login", html)
            self.assertIn("PNG - offset 5", html)
            self.assertIn(".hidden", html)
            self.assertIn("account/activity.json", html)

            with open(manifest_path, encoding="utf-8") as manifest_file:
                manifest = json.load(manifest_file)
            self.assertTrue(
                any(item["sha256"] == sha256_hash(b"hidden evidence") for item in manifest["device_files"])
            )
            self.assertEqual(len(manifest["account_export_files"]), 1)


if __name__ == '__main__':
    unittest.main()