import hashlib
import datetime
import struct


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Hash a file in bounded-memory chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_hash(data: bytes) -> str:
    """Return SHA256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def windows_timestamp_to_datetime(windows_ts: int) -> datetime.datetime | None:
    """
    Convert Windows FILETIME (100-nanosecond intervals since 1601-01-01)
    to a UTC datetime object.
    """
    if windows_ts == 0:
        return None
    epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    delta = datetime.timedelta(microseconds=windows_ts // 10)
    return epoch + delta


def webkit_timestamp_to_datetime(webkit_ts: int) -> datetime.datetime | None:
    """
    Convert WebKit/Chrome timestamp (microseconds since 1601-01-01)
    to a UTC datetime object.
    """
    return windows_timestamp_to_datetime(webkit_ts * 10)


def unix_micro_to_datetime(unix_micro: int) -> datetime.datetime:
    """Convert Unix microseconds to a UTC datetime object."""
    return datetime.datetime.fromtimestamp(unix_micro / 1_000_000, tz=datetime.timezone.utc)


def mac_absolute_to_datetime(absolute_time: float) -> datetime.datetime:
    """
    Convert Mac absolute time (seconds since 2001-01-01) to a UTC datetime object.
    """
    epoch = datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc)
    return epoch + datetime.timedelta(seconds=absolute_time)