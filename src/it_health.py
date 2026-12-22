import socket
import subprocess
import psutil


def get_service_status(service_name: str) -> str:
    """Consulta el estado de un servicio systemd."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", service_name],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return result.stdout.strip() or "unknown"
    except Exception:
        return "error"


def get_system_health(services: list[str]) -> dict:
    """Recolecta métricas de CPU, RAM, disco (/) y servicios systemd."""
    cpu = psutil.cpu_percent(interval=0.5)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage("/").percent

    service_states = {svc: get_service_status(svc) for svc in services}

    return {
        "hostname": socket.gethostname(),
        "cpu": cpu,
        "ram": ram,
        "disk": disk,
        "services": service_states,
    }
