from contextlib import closing
import sqlite3
import os
from pathlib import Path

from .utils import webkit_timestamp_to_datetime, unix_micro_to_datetime


class BrowserAnalyzer:
    def __init__(self, custom_paths: dict | None = None):
        """
        custom_paths: dict with optional keys:
            'chrome_history', 'firefox_places'
        """
        self.custom_paths = custom_paths or {}
        self.browser_data = []
        self.errors = []

    def analyze(self) -> list:
        self.browser_data = []
        self.errors = []
        self._analyze_chrome()
        self._analyze_firefox()
        return self.browser_data

    def _find_chrome_history(self) -> str | None:
        if 'chrome_history' in self.custom_paths:
            return self.custom_paths['chrome_history']

        home = os.path.expanduser("~")
        candidates = [
            os.path.join(home, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "History"),
            os.path.join(home, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "History.db"),
            os.path.join(home, "Google", "Chrome", "User Data", "Default", "History"),
            # Linux / macOS (if applicable)
            os.path.join(home, ".config", "google-chrome", "Default", "History"),
        ]
        profile_root = self.custom_paths.get("profile_root")
        if profile_root:
            candidates.insert(
                0,
                os.path.join(
                    profile_root,
                    "AppData",
                    "Local",
                    "Google",
                    "Chrome",
                    "User Data",
                    "Default",
                    "History",
                ),
            )
        for path in candidates:
            if os.path.exists(path):
                return path
        return None

    def _analyze_chrome(self):
        history_path = self._find_chrome_history()
        if not history_path:
            self.errors.append(
                {"source": "Chrome History", "error": "History database not found"}
            )
            print("Chrome History not found.")
            return

        try:
            uri = f"{Path(history_path).resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT urls.url, urls.title, visits.visit_time
                    FROM visits
                    JOIN urls ON visits.url = urls.id
                    ORDER BY visits.visit_time DESC
                    LIMIT 1000
                """)
                rows = cursor.fetchall()
            for url, title, ts in rows:
                dt = webkit_timestamp_to_datetime(ts)
                self.browser_data.append({
                    "browser": "Chrome",
                    "url": url,
                    "title": title,
                    "visit_time": dt.isoformat() if dt else None,
                })
        except Exception as e:
            self.errors.append({"source": history_path, "error": str(e)})
            print(f"Error parsing Chrome history: {e}")

    def _find_firefox_profile(self) -> str | None:
        if 'firefox_places' in self.custom_paths:
            return self.custom_paths['firefox_places']

        home = os.path.expanduser("~")
        profile_root = self.custom_paths.get("profile_root", home)
        base = os.path.join(
            profile_root, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles"
        )
        if not os.path.isdir(base):
            return None
        for profile in os.listdir(base):
            places = os.path.join(base, profile, "places.sqlite")
            if os.path.exists(places):
                return places
        return None

    def _analyze_firefox(self):
        places_path = self._find_firefox_profile()
        if not places_path:
            self.errors.append(
                {"source": "Firefox places.sqlite", "error": "History database not found"}
            )
            print("Firefox places.sqlite not found.")
            return

        try:
            uri = f"{Path(places_path).resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date
                    FROM moz_historyvisits
                    JOIN moz_places ON moz_places.id = moz_historyvisits.place_id
                    ORDER BY moz_historyvisits.visit_date DESC
                    LIMIT 1000
                """)
                rows = cursor.fetchall()
            for url, title, ts in rows:
                dt = unix_micro_to_datetime(ts)
                self.browser_data.append({
                    "browser": "Firefox",
                    "url": url,
                    "title": title,
                    "visit_time": dt.isoformat() if dt else None,
                })
        except Exception as e:
            self.errors.append({"source": places_path, "error": str(e)})
            print(f"Error parsing Firefox history: {e}")