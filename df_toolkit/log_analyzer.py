import re
from Evtx.Evtx import FileHeader  # python-evtx
import xml.etree.ElementTree as ET


class LogAnalyzer:
    def __init__(self, evtx_path: str | None = None, syslog_path: str | None = None):
        self.evtx_path = evtx_path
        self.syslog_path = syslog_path
        self.events = []

    def analyze(self) -> list:
        if self.evtx_path:
            self._parse_evtx()
        if self.syslog_path:
            self._parse_syslog()
        return self.events

    def _parse_evtx(self):
        try:
            with open(self.evtx_path, 'rb') as f:
                header = FileHeader(f, 0)
                for record in header.records():
                    xml_str = record.xml()
                    # Quick extraction of key details
                    event_id = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml_str)
                    time_created = re.search(r"<TimeCreated SystemTime='(.*?)'", xml_str)
                    # Extract all Data elements as dictionary
                    data_elems = re.findall(r"<Data Name='(.*?)'>(.*?)</Data>", xml_str)
                    details = {name: value for name, value in data_elems}

                    self.events.append({
                        "log_type": "Windows Event",
                        "event_id": event_id.group(1) if event_id else "-",
                        "time": time_created.group(1) if time_created else "-",
                        "details": str(details)[:200]
                    })
        except Exception as e:
            print(f"Error parsing evtx: {e}")

    def _parse_syslog(self):
        # Common syslog pattern: <Month> <Day> <Time> <host> <process>[PID]: message
        pattern = re.compile(
            r'(\S{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'
        )
        try:
            with open(self.syslog_path, 'r', errors='ignore') as f:
                for line in f:
                    match = pattern.match(line)
                    if match:
                        ts_str, host, proc, pid, msg = match.groups()
                        self.events.append({
                            "log_type": "Syslog",
                            "time": ts_str,
                            "host": host,
                            "process": proc,
                            "pid": pid if pid else "",
                            "message": msg[:200]
                        })
        except Exception as e:
            print(f"Error parsing syslog: {e}")