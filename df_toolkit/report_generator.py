import os
from jinja2 import Environment, FileSystemLoader
from datetime import datetime


class ReportGenerator:
    def __init__(self, template_dir: str | None = None):
        if template_dir is None:
            template_dir = os.path.join(os.path.dirname(__file__), '..', 'templates')
        self.env = Environment(loader=FileSystemLoader(template_dir))
        self.template = self.env.get_template('report_template.html')

    def generate(self, usb_data: list, browser_data: list, deleted_files: list,
                 log_events: list, output_path: str = "forensics_report.html") -> str:
        report_time = datetime.now().isoformat()
        html = self.template.render(
            report_time=report_time,
            usb_devices=usb_data,
            browser_history=browser_data,
            deleted_files=deleted_files,
            log_events=log_events[:100],  # limit to first 100 events
        )
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        return output_path