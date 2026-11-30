import argparse
import json
import os
import sys
from datetime import datetime, timezone

# Ensure the package can be imported when run directly
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from df_toolkit.account_export_analyzer import AccountExportAnalyzer
from df_toolkit.usb_analyzer import USBAnalyzer
from df_toolkit.browser_analyzer import BrowserAnalyzer
from df_toolkit.deleted_files_analyzer import DeletedFileAnalyzer
from df_toolkit.device_analyzer import DeviceAnalyzer
from df_toolkit.log_analyzer import LogAnalyzer
from df_toolkit.report_generator import ReportGenerator
from df_toolkit.utils import sha256_file


def main():
    parser = argparse.ArgumentParser(description="Digital Forensics Toolkit")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # USB subcommand
    usb_parser = subparsers.add_parser("usb", help="Extract USB history")
    usb_parser.add_argument("--system", required=True, help="Path to SYSTEM hive")
    usb_parser.add_argument("--ntuser", help="Path to NTUSER.DAT hive")

    # Browser subcommand
    browser_parser = subparsers.add_parser("browser", help="Extract browser history")
    browser_parser.add_argument("--chrome", help="Path to Chrome History")
    browser_parser.add_argument("--firefox", help="Path to Firefox places.sqlite")

    # Deleted files subcommand
    deleted_parser = subparsers.add_parser("deleted", help="Recover deleted files by carving")
    deleted_parser.add_argument("--image", required=True, help="Disk image or raw file")
    deleted_parser.add_argument("--output", default="recovered_files", help="Output directory")

    # Logs subcommand
    log_parser = subparsers.add_parser("logs", help="Analyze system logs")
    log_parser.add_argument("--evtx", help="Path to Windows Event Log (.evtx)")
    log_parser.add_argument("--syslog", help="Path to Linux syslog")

    # Collect evidence from authorized sources and generate a report and manifest.
    full_parser = subparsers.add_parser(
        "collect",
        aliases=["full"],
        help="Collect and analyze authorized evidence sources",
    )
    full_parser.add_argument("--source", help="Directory on an authorized device or an acquired profile")
    full_parser.add_argument("--account-export", help="User-provided account export directory or ZIP")
    full_parser.add_argument("--system", help="SYSTEM hive for USB")
    full_parser.add_argument("--ntuser", help="NTUSER.DAT hive")
    full_parser.add_argument("--chrome", help="Chrome history path")
    full_parser.add_argument("--firefox", help="Firefox places.sqlite")
    full_parser.add_argument("--image", help="Disk image for carving")
    full_parser.add_argument("--carve-output", default="recovered_files")
    full_parser.add_argument("--evtx", help="EVTX log")
    full_parser.add_argument("--syslog", help="Syslog path")
    full_parser.add_argument("--report", default="forensics_report.html", help="Output report file")
    full_parser.add_argument("--manifest", default="evidence_manifest.json", help="Output evidence manifest")

    args = parser.parse_args()

    if args.command in ("collect", "full"):
        if not any(
            (
                args.source,
                args.account_export,
                args.system,
                args.ntuser,
                args.chrome,
                args.firefox,
                args.image,
                args.evtx,
                args.syslog,
            )
        ):
            parser.error("Provide at least one authorized evidence source")
        if os.path.abspath(args.report) == os.path.abspath(args.manifest):
            parser.error("--report and --manifest must use different output paths")
        if args.source:
            outputs = [args.report, args.manifest]
            if args.image:
                outputs.append(args.carve_output)
            source_root = os.path.normcase(os.path.realpath(args.source))
            for output in outputs:
                output_path = os.path.normcase(os.path.realpath(output))
                try:
                    inside_source = os.path.commonpath([source_root, output_path]) == source_root
                except ValueError:
                    inside_source = False
                if inside_source:
                    parser.error(
                        f"Output path must be outside the read-only source directory: {output}"
                    )

    if args.command == "usb":
        analyzer = USBAnalyzer(args.system, args.ntuser)
        result = analyzer.analyze()
        for d in result:
            print(f"{d['device_name']} | Serial: {d['serial_number']} | First: {d['first_install_time']} | Last: {d['last_arrival_time']}")

    elif args.command == "browser":
        custom = {}
        if args.chrome:
            custom['chrome_history'] = args.chrome
        if args.firefox:
            custom['firefox_places'] = args.firefox
        analyzer = BrowserAnalyzer(custom)
        data = analyzer.analyze()
        for entry in data[:100]:  # print first 100
            print(f"{entry['browser']} | {entry['visit_time']} | {entry['url']}")

    elif args.command == "deleted":
        analyzer = DeletedFileAnalyzer(args.image, args.output)
        recovered = analyzer.carve()
        print(f"Recovered {len(recovered)} files to {args.output}")

    elif args.command == "logs":
        analyzer = LogAnalyzer(args.evtx, args.syslog)
        events = analyzer.analyze()
        for e in events:
            print(f"[{e['log_type']}] {e.get('time')}: {e.get('details') or e.get('message')}")

    elif args.command in ("collect", "full"):
        usb_data = []
        browser_data = []
        deleted_files = []
        log_events = []
        device_files = []
        account_export_files = []
        collection_errors = []
        input_files = [
            path
            for path in (
                args.system,
                args.ntuser,
                args.chrome,
                args.firefox,
                args.image,
                args.evtx,
                args.syslog,
                args.account_export if args.account_export and os.path.isfile(args.account_export) else None,
            )
            if path
        ]
        source_hashes = {}
        for path in input_files:
            try:
                source_hashes[os.path.abspath(path)] = {
                    "before_analysis": sha256_file(path),
                    "after_analysis": None,
                    "unchanged": None,
                }
            except OSError as e:
                collection_errors.append({"source": path, "error": f"Source hashing: {e}"})

        if args.system:
            try:
                usb_analyzer = USBAnalyzer(args.system, args.ntuser)
                usb_data = usb_analyzer.analyze()
            except Exception as e:
                collection_errors.append({"source": args.system, "error": f"USB analysis: {e}"})

        if args.chrome or args.firefox or args.source:
            custom = {}
            if args.chrome:
                custom['chrome_history'] = args.chrome
            if args.firefox:
                custom['firefox_places'] = args.firefox
            if args.source:
                custom["profile_root"] = args.source
            try:
                browser_analyzer = BrowserAnalyzer(custom)
                browser_data = browser_analyzer.analyze()
                collection_errors.extend(browser_analyzer.errors)
            except Exception as e:
                collection_errors.append({"source": "browser history", "error": str(e)})

        if args.image:
            try:
                da = DeletedFileAnalyzer(args.image, args.carve_output)
                deleted_files = da.carve()
            except Exception as e:
                collection_errors.append({"source": args.image, "error": f"File carving: {e}"})

        if args.source:
            try:
                device_analyzer = DeviceAnalyzer(args.source)
                device_files = device_analyzer.analyze()
                collection_errors.extend(device_analyzer.errors)
            except Exception as e:
                collection_errors.append({"source": args.source, "error": f"Device inventory: {e}"})

        if args.account_export:
            try:
                export_analyzer = AccountExportAnalyzer(args.account_export)
                account_export_files = export_analyzer.analyze()
                collection_errors.extend(export_analyzer.errors)
            except Exception as e:
                collection_errors.append(
                    {"source": args.account_export, "error": f"Account export: {e}"}
                )

        if args.evtx or args.syslog:
            try:
                la = LogAnalyzer(args.evtx, args.syslog)
                log_events = la.analyze()
            except Exception as e:
                collection_errors.append({"source": "system logs", "error": str(e)})

        for path in input_files:
            absolute_path = os.path.abspath(path)
            if absolute_path not in source_hashes:
                continue
            try:
                after_hash = sha256_file(path)
                source_hashes[absolute_path]["after_analysis"] = after_hash
                source_hashes[absolute_path]["unchanged"] = (
                    source_hashes[absolute_path]["before_analysis"] == after_hash
                )
                if not source_hashes[absolute_path]["unchanged"]:
                    collection_errors.append(
                        {
                            "source": path,
                            "error": "Source content changed during analysis; verify the evidence copy",
                        }
                    )
            except OSError as e:
                collection_errors.append({"source": path, "error": f"Final source hashing: {e}"})

        rg = ReportGenerator()
        out_path = rg.generate(
            usb_data,
            browser_data,
            deleted_files,
            log_events,
            args.report,
            device_files,
            account_export_files,
            collection_errors,
        )
        manifest = {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "sources": {
                "device_directory": os.path.abspath(args.source) if args.source else None,
                "account_export": os.path.abspath(args.account_export) if args.account_export else None,
                "disk_image": os.path.abspath(args.image) if args.image else None,
                "system_hive": os.path.abspath(args.system) if args.system else None,
                "browser_history": [
                    os.path.abspath(path) for path in (args.chrome, args.firefox) if path
                ],
                "evtx": os.path.abspath(args.evtx) if args.evtx else None,
                "syslog": os.path.abspath(args.syslog) if args.syslog else None,
            },
            "usb_devices": usb_data,
            "browser_history": browser_data,
            "recovered_files": deleted_files,
            "device_files": device_files,
            "account_export_files": account_export_files,
            "log_events": log_events,
            "collection_errors": collection_errors,
            "source_hashes": source_hashes,
        }
        with open(args.manifest, "w", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file, indent=2, ensure_ascii=False)
            manifest_file.write("\n")

        for error in collection_errors:
            print(f"Collection warning: {error}")
        print(f"Report generated: {out_path}")
        print(f"Evidence manifest generated: {args.manifest}")


if __name__ == "__main__":
    main()