from pathlib import Path
import time
import yaml
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from it_health import get_system_health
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


def build_dashboard(
    health: dict,
    alerts: list[dict],
    responder: Responder,
    logger: IncidentLogger,
    osint_enricher: OSINTEnricher,
    reporter: ReportGenerator,
) -> Panel:
    health_table = Table(
        title=f"IT Health Monitor - {health['hostname']}",
        expand=True,
        header_style="bold white",
    )
    health_table.add_column("Componente", style="cyan")
    health_table.add_column("Valor / Estado", justify="center")
    health_table.add_column("Estado", justify="center")

    def status_badge(value: float, warn: float = 80.0) -> str:
        return "[bold red]ALERTA[/bold red]" if value >= warn else "[bold green]OK[/bold green]"

    health_table.add_row("CPU", f"{health['cpu']:.1f}%", status_badge(health["cpu"]))
    health_table.add_row("RAM", f"{health['ram']:.1f}%", status_badge(health["ram"]))
    health_table.add_row("Disco (/)", f"{health['disk']:.1f}%", status_badge(health["disk"], 85.0))

    for svc, state in health["services"].items():
        badge = "[bold green]OK[/bold green]" if state == "active" else "[bold red]DOWN[/bold red]"
        health_table.add_row(f"Servicio: {svc}", state, badge)

    soc_table = Table(
        title="SOC L1 - Alertas en Vivo",
        expand=True,
        header_style="bold white",
    )
    soc_table.add_column("IP Atacante", style="bold red")
    soc_table.add_column("Eventos", justify="center")
    soc_table.add_column("MITRE ATT&CK", style="yellow")
    soc_table.add_column("OSINT", style="cyan")
    soc_table.add_column("Acción / Defensa", justify="center")

    if not alerts:
        soc_table.add_row("-", "0", "Sin amenazas detectadas", "-", "[green]MONITOREANDO[/green]")
    else:
        for alert in alerts:
            action = responder.handle_threat(alert["ip"])
            osint = osint_enricher.enrich_ip(alert["ip"])
            logger.log_incident(
                ip=alert["ip"],
                attempts=alert["attempts"],
                mitre=alert["mitre"],
                action=action,
            )
            reporter.generate_report(
                hostname=health["hostname"],
                ip=alert["ip"],
                attempts=alert["attempts"],
                mitre=alert["mitre"],
                action=action,
                osint=osint,
            )

            if action == "ALLOWLISTED":
                action_styled = f"[cyan]{action}[/cyan]"
            elif action.startswith("SIMULADO"):
                action_styled = f"[magenta]{action}[/magenta]"
            elif action.startswith("BLOQUEADA"):
                action_styled = f"[bold red]{action}[/bold red]"
            else:
                action_styled = f"[yellow]{action}[/yellow]"

            soc_table.add_row(
                alert["ip"],
                str(alert["attempts"]),
                alert["mitre"],
                osint["scope"],
                action_styled,
            )

    return Panel(
        Group(health_table, soc_table),
        title="[bold cyan]MONITOR THE SITUATION - SOC L1 LIVE[/bold cyan]",
        border_style="magenta",
    )


def main() -> None:
    cfg = load_config()
    refresh = cfg["monitor"].get("refresh_seconds", 5)
    services = cfg["monitor"].get("services", ["ssh.socket", "ufw"])
    log_path = cfg["soc"].get("auth_log_path", "/var/log/auth.log")
    threshold = cfg["soc"].get("failed_attempts_threshold", 5)
    ufw_log_path = cfg["soc"].get("ufw_log_path", "/var/log/ufw.log")
    port_threshold = cfg["soc"].get("port_scan_threshold", 10)
    allowlist = cfg["responder"].get("allowlist", [])

    responder = Responder(
        auto_block=cfg["responder"].get("auto_block", False),
        allowlist=allowlist,
    )
    logger = IncidentLogger()
    osint_enricher = OSINTEnricher()
    reporter = ReportGenerator()

    console = Console()
    try:
        with Live(console=console, refresh_per_second=1) as live:
            while True:
                health = get_system_health(services)
                alerts = (
                    detect_ssh_bruteforce(log_path, threshold)
                    + detect_port_scan(ufw_log_path, port_threshold)
                    + detect_unauthorized_ssh_login(log_path, allowlist)
                    + detect_user_creation(log_path)
                )
                live.update(
                    build_dashboard(health, alerts, responder, logger, osint_enricher, reporter)
                )
                time.sleep(refresh)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Agente detenido por el usuario.[/bold yellow]")


if __name__ == "__main__":
    main()
