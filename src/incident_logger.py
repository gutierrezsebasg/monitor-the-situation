from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

LOGS_DIR = Path(__file__).resolve().parent.parent / "logs"
LOG_FILE = LOGS_DIR / "incidents.json"
DB_FILE = LOGS_DIR / "incidents.db"


class IncidentLogger:
    """Registra incidentes SOC en logs/incidents.json y en SQLite (logs/incidents.db)."""

    def __init__(self, log_file: Path = LOG_FILE, db_file: Path = DB_FILE):
        self.log_file = log_file
        self.db_file = db_file
        self.logged_events: set[tuple[str, str, str]] = set()
        self._init_db()

    def _init_db(self) -> None:
        self.db_file.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_file) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    attempts INTEGER NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    action TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log_incident(self, ip: str, attempts: int, mitre: str, action: str) -> None:
        event_key = (ip, mitre, action)
        if event_key in self.logged_events:
            return

        timestamp = datetime.now(timezone.utc).isoformat()
        record = {
            "timestamp_utc": timestamp,
            "source_ip": ip,
            "attempts": attempts,
            "mitre_technique": mitre,
            "action": action,
        }

        with sqlite3.connect(self.db_file) as conn:
            conn.execute(
                """
                INSERT INTO incidents (timestamp_utc, source_ip, attempts, mitre_technique, action)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp, ip, attempts, mitre, action),
            )
            conn.commit()

        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        incidents = []
        if self.log_file.exists():
            try:
                content = self.log_file.read_text(encoding="utf-8").strip()
                if content:
                    incidents = json.loads(content)
            except (json.JSONDecodeError, OSError):
                incidents = []

        incidents.append(record)
        self.log_file.write_text(
            json.dumps(incidents, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        self.logged_events.add(event_key)
