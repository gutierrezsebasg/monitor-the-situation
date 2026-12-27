SSH_ACCEPTED_REGEX = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)
USERADD_REGEX = re.compile(r"useradd\[\d+\]: new user: name=([^,\s]+)")


def detect_unauthorized_ssh_login(
    log_path: str, allowlist: list[str] | None = None
) -> list[dict]:
    """Detecta accesos SSH exitosos desde IPs fuera de la allowlist (MITRE T1078)."""
    allowed = set(allowlist or [])
    logins_by_ip: dict[str, int] = defaultdict(int)
    path = Path(log_path)

    if not path.exists():
        return []

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except PermissionError:
        return []

    for line in lines:
        match = SSH_ACCEPTED_REGEX.search(line)
        if match:
            ip = match.group(2)
            if ip not in allowed:
                logins_by_ip[ip] += 1

    return [
        {
            "ip": ip,
            "attempts": count,
            "mitre": "T1078 - Valid Accounts",
        }
        for ip, count in logins_by_ip.items()
    ]


def detect_user_creation(log_path: str) -> list[dict]:
    """Detecta creación de cuentas locales en el servidor (MITRE T1136)."""
    created_users: dict[str, int] = defaultdict(int)
    path = Path(log_path)

    if not path.exists():
        return []

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except PermissionError:
        return []

    for line in lines:
        match = USERADD_REGEX.search(line)
        if match:
            user = match.group(1)
            created_users[user] += 1

    return [
        {
            "ip": "127.0.0.1",
            "attempts": count,
            "mitre": f"T1136 - Create Account ({user})",
        }
        for user, count in created_users.items()
    ]
