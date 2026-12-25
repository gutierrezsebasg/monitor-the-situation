from collections import Counter, defaultdict
from pathlib import Path
import re
import subprocess

FAILED_SSH_REGEX = re.compile(
    r"(?:Failed password|Invalid user).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})"
)

UFW_BLOCK_REGEX = re.compile(
    r"\[UFW BLOCK\].*?SRC=(\d{1,3}(?:\.\d{1,3}){3}).*?DPT=(\d+)"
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
                    attempts[match.group(1)] += 1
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


def _read_ufw_lines(ufw_log_path: str) -> list[str]:
    """Lee líneas de /var/log/ufw.log o hace fallback a journalctl -k."""
    path = Path(ufw_log_path)
    if path.exists():
        try:
            return path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except PermissionError:
            return []

    try:
        result = subprocess.run(
            ["journalctl", "-k", "--no-pager", "-n", "1000"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.stdout.splitlines()
    except Exception:
        return []


def detect_port_scan(ufw_log_path: str, port_threshold: int = 10) -> list[dict]:
    """Detecta IPs escaneando múltiples puertos bloqueados por UFW (MITRE T1046)."""
    ports_by_ip: dict[str, set[str]] = defaultdict(set)
    for line in _read_ufw_lines(ufw_log_path):
        match = UFW_BLOCK_REGEX.search(line)
        if match:
            ip, port = match.group(1), match.group(2)
            ports_by_ip[ip].add(port)

    alerts = []
    for ip, ports in ports_by_ip.items():
        if len(ports) >= port_threshold:
            alerts.append(
                {
                    "ip": ip,
                    "attempts": len(ports),
                    "mitre": "T1046 - Network Service Discovery",
                }
            )
    return alerts
