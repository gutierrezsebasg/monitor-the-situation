import subprocess


class Responder:
    """Motor de respuesta: allowlist, modo simulación y bloqueo prioritario en UFW."""

    def __init__(self, auto_block: bool = False, allowlist: list[str] | None = None):
        self.auto_block = auto_block
        self.allowlist = set(allowlist or [])
        self.blocked_ips: set[str] = set()

    def handle_threat(self, ip: str) -> str:
        if ip in self.allowlist:
            return "ALLOWLISTED"

        if not self.auto_block:
            return "SIMULADO (auto_block off)"

        if ip in self.blocked_ips:
            return "BLOQUEADA (UFW)"

        try:
            subprocess.run(
                ["ufw", "insert", "1", "deny", "from", ip, "to", "any"],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
            self.blocked_ips.add(ip)
            return "BLOQUEADA (UFW)"
        except Exception:
            return "ERROR UFW"
