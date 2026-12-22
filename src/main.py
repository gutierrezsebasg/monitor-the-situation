from pathlib import Path
import time
import yaml
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from it_health import get_system_health
from soc_detector import detect_ssh_bruteforce
from responder import Responder

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "config.yaml"


def load_config() -> dict:
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def build_dashboard(health: dict, alerts: list[dict], responder: Responder) -> Panel:
    # Tabla 1: Salud TI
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

    # Tabla 2: Alertas SOC L1
    soc_table = Table(
        title="SOC L1 - Alertas en Vivo",
        expand=True,
        header_style="bold white",
    )
    soc_table.add_column("IP Atacante", style="bold red")
    soc_table.add_column("Intentos", justify="center")
    soc_table.add_column("MITRE ATT&CK", style="yellow")
    soc_table.add_column("Acción / Defensa", justify="center")

    if not alerts:
        soc_table.add_row("-", "0", "Sin amenazas detectadas", "[green]MONITOREANDO[/green]")
    else:
        for alert in alerts:
            action = responder.handle_threat(alert["ip"])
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

    responder = Responder(
        auto_block=cfg["responder"].get("auto_block", False),
        allowlist=cfg["responder"].get("allowlist", []),
    )

    console = Console()
    try:
        with Live(console=console, refresh_per_second=1) as live:
            while True:
                health = get_system_health(services)
                alerts = detect_ssh_bruteforce(log_path, threshold)
                live.update(build_dashboard(health, alerts, responder))
                time.sleep(refresh)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Agente detenido por el usuario.[/bold yellow]")


if __name__ == "__main__":
    main()
