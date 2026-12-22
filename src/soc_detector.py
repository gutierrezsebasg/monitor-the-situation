from collections import Counter
from pathlib import Path
import re

# Patrones comunes de fallo SSH en /var/log/auth.log
FAILED_SSH_REGEX = re.compile(
    r"(?:Failed password|Invalid user).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})"
)


def detect_ssh_bruteforce(log_path: str, threshold: int = 5) -> list[dict]:
    """Analiza /var/log/auth.log y devuelve IPs que superan el umbral (MITRE T1110)."""
    path = Path(log_path)
    if not path.exists():
        return []

    attempts = Counter()
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                match = FAILED_SSH_REGEX.search(line)
                if match:
                    ip = match.group(1)
                    attempts[ip] += 1
    except PermissionError:
        return []

    alerts = []
    for ip, count in attempts.most_common():
        if count >= threshold:
            alerts.append(
                {
                    "ip": ip,
                    "attempts": count,
                    "mitre": "T1110 - Brute Force",
                }
            )
    return alerts
