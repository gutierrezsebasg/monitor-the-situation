from pathlib import Path
import signal
import sys
import time
import yaml

from it_health import get_system_health
from soc_detector import detect_ssh_bruteforce, detect_port_scan
from responder import Responder
from incident_logger import IncidentLogger

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "config.yaml"
RUNNING = True


def _handle_stop(signum, frame):
    global RUNNING
    print("[MTS-DAEMON] Señal de detención recibida. Cerrando...", flush=True)
    RUNNING = False


def load_config() -> dict:
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    cfg = load_config()
    refresh = cfg["monitor"].get("refresh_seconds", 5)
    services = cfg["monitor"].get("services", ["ssh.socket", "ufw"])
    log_path = cfg["soc"].get("auth_log_path", "/var/log/auth.log")
    threshold = cfg["soc"].get("failed_attempts_threshold", 5)
    ufw_log_path = cfg["soc"].get("ufw_log_path", "/var/log/ufw.log")
    port_threshold = cfg["soc"].get("port_scan_threshold", 10)

    responder = Responder(
        auto_block=cfg["responder"].get("auto_block", False),
        allowlist=cfg["responder"].get("allowlist", []),
    )
    logger = IncidentLogger()
    seen_alerts: set[tuple[str, str]] = set()

    print("[MTS-DAEMON] Agente SOC L1 iniciado en segundo plano.", flush=True)

    while RUNNING:
        health = get_system_health(services)
        alerts = detect_ssh_bruteforce(log_path, threshold) + detect_port_scan(
            ufw_log_path, port_threshold
        )

        for alert in alerts:
            action = responder.handle_threat(alert["ip"])
            logger.log_incident(
                ip=alert["ip"],
                attempts=alert["attempts"],
                mitre=alert["mitre"],
                action=action,
            )
            key = (alert["ip"], alert["mitre"])
            if key not in seen_alerts:
                print(
                    f"[ALERTA] IP={alert['ip']} | Eventos={alert['attempts']} | "
                    f"MITRE={alert['mitre']} | Acción={action}",
                    flush=True,
                )
                seen_alerts.add(key)

        if health["cpu"] >= 80.0 or health["ram"] >= 80.0 or health["disk"] >= 85.0:
            print(
                f"[HEALTH-WARN] CPU={health['cpu']:.1f}% RAM={health['ram']:.1f}% "
                f"DISK={health['disk']:.1f}%",
                flush=True,
            )

        time.sleep(refresh)

    sys.exit(0)


if __name__ == "__main__":
    main()
