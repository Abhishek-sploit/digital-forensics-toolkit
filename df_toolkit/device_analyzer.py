import hashlib
import os
import stat
from datetime import datetime, timezone


class DeviceAnalyzer:
    """Create a read-only, hashed inventory of a supplied directory tree."""

    def __init__(self, source_path: str):
        self.source_path = os.path.abspath(source_path)
        self.files = []
        self.errors = []

    def analyze(self) -> list:
        if not os.path.isdir(self.source_path):
            raise NotADirectoryError(f"Evidence source is not a directory: {self.source_path}")

        self.files = []
        self.errors = []
        hidden_directories = set()
        for root, directories, filenames in os.walk(
            self.source_path,
            topdown=True,
            followlinks=False,
            onerror=self._record_walk_error,
        ):
            directories.sort()
            filenames.sort()

            for name in list(directories):
                path = os.path.join(root, name)
                try:
                    file_stat = os.stat(path, follow_symlinks=False)
                except OSError as error:
                    self._record_error(path, error)
                    continue
                if stat.S_ISLNK(file_stat.st_mode):
                    directories.remove(name)
                    self._record_error(path, "Symbolic link not followed")
                    continue
                attributes = getattr(file_stat, "st_file_attributes", 0)
                hidden = self._is_hidden(name, attributes) or root in hidden_directories
                if hidden:
                    hidden_directories.add(path)
                    self.files.append(
                        self._entry(path, file_stat, is_directory=True, hidden=hidden)
                    )

            for name in filenames:
                path = os.path.join(root, name)
                try:
                    file_stat = os.stat(path, follow_symlinks=False)
                    if stat.S_ISLNK(file_stat.st_mode):
                        self._record_error(path, "Symbolic link not followed")
                        continue
                    if not stat.S_ISREG(file_stat.st_mode):
                        continue
                    digest = self._hash_file(path)
                    current_stat = os.stat(path, follow_symlinks=False)
                    if (file_stat.st_size, file_stat.st_mtime_ns) != (
                        current_stat.st_size,
                        current_stat.st_mtime_ns,
                    ):
                        self._record_error(path, "File changed while it was being acquired")
                        continue
                    attributes = getattr(file_stat, "st_file_attributes", 0)
                    hidden = (
                        self._is_hidden(name, attributes)
                        or root in hidden_directories
                        or any(part.startswith(".") for part in os.path.relpath(path, self.source_path).split(os.sep))
                    )
                    self.files.append(
                        self._entry(
                            path,
                            file_stat,
                            sha256=digest,
                            is_directory=False,
                            hidden=hidden,
                        )
                    )
                except OSError as error:
                    self._record_error(path, error)

        return self.files

    @staticmethod
    def _hash_file(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as evidence_file:
            for chunk in iter(lambda: evidence_file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _is_hidden(name: str, attributes: int) -> bool:
        return name.startswith(".") or bool(attributes & 0x2)

    def _entry(
        self,
        path: str,
        file_stat,
        sha256: str | None = None,
        is_directory: bool = False,
        hidden: bool | None = None,
    ) -> dict:
        attributes = getattr(file_stat, "st_file_attributes", 0)
        return {
            "path": os.path.relpath(path, self.source_path),
            "name": os.path.basename(path),
            "type": "directory" if is_directory else "file",
            "size": file_stat.st_size if not is_directory else None,
            "modified_time": datetime.fromtimestamp(
                file_stat.st_mtime, tz=timezone.utc
            ).isoformat(),
            "hidden": hidden if hidden is not None else self._is_hidden(os.path.basename(path), attributes),
            "system": bool(attributes & 0x4),
            "sha256": sha256,
        }

    def _record_walk_error(self, error: OSError) -> None:
        self._record_error(error.filename or self.source_path, error)

    def _record_error(self, path: str, error) -> None:
        self.errors.append({"path": path, "error": str(error)})
