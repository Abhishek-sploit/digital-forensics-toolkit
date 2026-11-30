import os
from jinja2 import Environment, FileSystemLoader, select_autoescape
from datetime import datetime


class ReportGenerator:
    def __init__(self, template_dir: str | None = None):
        if template_dir is None:
            template_dir = os.path.join(os.path.dirname(__file__), 'templates')
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(['html', 'htm', 'xml']),
        )
        self.template = self.env.get_template('report_template.html')

    def generate(self, usb_data: list, browser_data: list, deleted_files: list,
                 log_events: list, output_path: str = "forensics_report.html",
                 device_files: list | None = None, account_export_files: list | None = None,
                 collection_errors: list | None = None) -> str:
        report_time = datetime.now().isoformat()
        html = self.template.render(
            report_time=report_time,
            usb_devices=usb_data,
            browser_history=browser_data,
            deleted_files=deleted_files,
            log_events=log_events[:100],  # limit to first 100 events
            device_files=device_files or [],
            account_export_files=account_export_files or [],
            collection_errors=collection_errors or [],
        )
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        return output_path