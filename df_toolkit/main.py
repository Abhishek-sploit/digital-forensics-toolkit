import argparse
import os
import sys

# Ensure the package can be imported when run directly
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from df_toolkit.usb_analyzer import USBAnalyzer
from df_toolkit.browser_analyzer import BrowserAnalyzer
from df_toolkit.deleted_files_analyzer import DeletedFileAnalyzer
from df_toolkit.log_analyzer import LogAnalyzer
from df_toolkit.report_generator import ReportGenerator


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

    # Full analysis subcommand (runs all modules and generates report)
    full_parser = subparsers.add_parser("full", help="Run all analyzers and generate HTML report")
    full_parser.add_argument("--system", help="SYSTEM hive for USB")
    full_parser.add_argument("--ntuser", help="NTUSER.DAT hive")
    full_parser.add_argument("--chrome", help="Chrome history path")
    full_parser.add_argument("--firefox", help="Firefox places.sqlite")
    full_parser.add_argument("--image", help="Disk image for carving")
    full_parser.add_argument("--carve-output", default="recovered_files")
    full_parser.add_argument("--evtx", help="EVTX log")
    full_parser.add_argument("--syslog", help="Syslog path")
    full_parser.add_argument("--report", default="forensics_report.html", help="Output report file")

    args = parser.parse_args()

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

    elif args.command == "full":
        usb_data = []
        browser_data = []
        deleted_files = []
        log_events = []

        if args.system:
            try:
                usb_analyzer = USBAnalyzer(args.system, args.ntuser)
                usb_data = usb_analyzer.analyze()
            except Exception as e:
                print(f"USB analysis error: {e}")

        try:
            custom = {}
            if args.chrome:
                custom['chrome_history'] = args.chrome
            if args.firefox:
                custom['firefox_places'] = args.firefox
            browser_analyzer = BrowserAnalyzer(custom)
            browser_data = browser_analyzer.analyze()
        except Exception as e:
            print(f"Browser analysis error: {e}")

        if args.image:
            try:
                da = DeletedFileAnalyzer(args.image, args.carve_output)
                deleted_files = da.carve()
            except Exception as e:
                print(f"Deleted file recovery error: {e}")

        if args.evtx or args.syslog:
            try:
                la = LogAnalyzer(args.evtx, args.syslog)
                log_events = la.analyze()
            except Exception as e:
                print(f"Log analysis error: {e}")

        # Generate final report
        rg = ReportGenerator()
        out_path = rg.generate(usb_data, browser_data, deleted_files, log_events, args.report)
        print(f"Report generated: {out_path}")


if __name__ == "__main__":
    main()