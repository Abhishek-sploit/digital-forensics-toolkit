import hashlib
import os
import zipfile

from .device_analyzer import DeviceAnalyzer


class AccountExportAnalyzer:
    """Inventory a user-supplied export without logging into an account or extracting archives."""

    def __init__(self, export_path: str):
        self.export_path = os.path.abspath(export_path)
        self.entries = []
        self.errors = []

    def analyze(self) -> list:
        if os.path.isdir(self.export_path):
            analyzer = DeviceAnalyzer(self.export_path)
            self.entries = analyzer.analyze()
            self.errors = analyzer.errors
            return self.entries

        if not os.path.isfile(self.export_path):
            raise FileNotFoundError(f"Account export not found: {self.export_path}")
        if not zipfile.is_zipfile(self.export_path):
            raise ValueError("Account export must be a directory or a ZIP archive")

        self.entries = []
        self.errors = []
        with zipfile.ZipFile(self.export_path) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                try:
                    digest = hashlib.sha256()
                    with archive.open(member, "r") as contents:
                        for chunk in iter(lambda: contents.read(1024 * 1024), b""):
                            digest.update(chunk)
                    self.entries.append(
                        {
                            "path": member.filename,
                            "name": os.path.basename(member.filename),
                            "type": "archive member",
                            "size": member.file_size,
                            "modified_time": None,
                            "hidden": any(
                                part.startswith(".") for part in member.filename.split("/")
                            ),
                            "system": False,
                            "sha256": digest.hexdigest(),
                        }
                    )
                except (OSError, RuntimeError, zipfile.BadZipFile) as error:
                    self.errors.append({"path": member.filename, "error": str(error)})

        return self.entries
