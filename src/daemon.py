from pathlib import Path
import socket
import time
import yaml

from soc_detector import (
    detect_ssh_bruteforce,
    detect_port_scan,
    detect_unauthorized_ssh_login,
    detect_user_creation,
)
from responder import Responder
from incident_logger import IncidentLogger
from osint_enrichment import OSINTEnricher
from report_generator import ReportGenerator

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "config.yaml"


def load_config() -> dict:
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def run_daemon() -> None:
    hostname = socket.gethostname()
    logger = IncidentLogger()
    enricher = OSINTEnricher()
    reporter = ReportGenerator()
    processed_alerts = set()

    print(f"[MTS-DAEMON] Iniciado en {hostname}. Monitoreando en segundo plano...", flush=True)

    while True:
        try:
            config = load_config()
            interval = config.get("monitor", {}).get("refresh_seconds", 5)
            soc_cfg = config.get("soc", {})
            resp_cfg = config.get("responder", {})
            auth_log = soc_cfg.get("auth_log_path", "/var/log/auth.log")
            allowlist = resp_cfg.get("allowlist", [])

            responder = Responder(
                auto_block=resp_cfg.get("auto_block", False),
                allowlist=allowlist,
            )

            alerts = []
            alerts.extend(
                detect_ssh_bruteforce(
                    auth_log,
                    soc_cfg.get("failed_attempts_threshold", 5),
                )
            )
            alerts.extend(
                detect_port_scan(
                    soc_cfg.get("ufw_log_path", "/var/log/ufw.log"),
                    soc_cfg.get("port_scan_threshold", 10),
                )
            )
            alerts.extend(detect_unauthorized_ssh_login(auth_log, allowlist))
            alerts.extend(detect_user_creation(auth_log))

            for alert in alerts:
                ip = alert["ip"]
                mitre = alert["mitre"]
                attempts = alert.get("attempts", alert.get("count", 0))
                alert_key = (ip, mitre)

                if alert_key in processed_alerts:
                    continue

                action = responder.handle_threat(ip)
                osint = enricher.enrich_ip(ip)

                logger.log_incident(ip=ip, attempts=attempts, mitre=mitre, action=action)
                report_path = reporter.generate_report(
                    hostname=hostname,
                    ip=ip,
                    attempts=attempts,
                    mitre=mitre,
                    action=action,
                    osint=osint,
                )

                processed_alerts.add(alert_key)
                print(
                    f"[ALERTA] {ip} | {mitre} ({attempts} eventos) | {action} | Reporte: {report_path}",
                    flush=True,
                )

        except Exception as e:
            print(f"[ERROR] Ciclo daemon: {e}", flush=True)

        time.sleep(interval)


if __name__ == "__main__":
    run_daemon()
