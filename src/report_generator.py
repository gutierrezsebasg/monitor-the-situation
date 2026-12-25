from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"


class ReportGenerator:
    """Genera reportes de incidentes SOC L1 en formato Markdown."""

    def __init__(self, reports_dir: Path = REPORTS_DIR):
        self.reports_dir = reports_dir
        self.generated_keys: set[tuple[str, str]] = set()

    def _next_incident_id(self) -> str:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        year = datetime.now(timezone.utc).year
        existing = sorted(self.reports_dir.glob(f"INC-{year}-*.md"))
        next_num = len(existing) + 1
        return f"INC-{year}-{next_num:03d}"

    def generate_report(
        self,
        hostname: str,
        ip: str,
        attempts: int,
        mitre: str,
        action: str,
        osint: dict,
    ) -> Path | None:
        key = (ip, mitre)
        if key in self.generated_keys:
            return None

        inc_id = self._next_incident_id()
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        severity = "ALTA" if "T1110" in mitre else "MEDIA"

        content = f"""# Reporte de Incidente SOC L1 - {inc_id}

## Resumen Ejecutivo
- **ID de Incidente:** {inc_id}
- **Fecha / Hora (UTC):** {timestamp}
- **Servidor Afectado:** `{hostname}`
- **Severidad:** {severity}
- **Estado:** Contenido ({action})

## Detalles de la Detección
| Campo | Valor |
| :--- | :--- |
| **IP Origen** | `{ip}` |
| **Técnica MITRE ATT&CK** | {mitre} |
| **Eventos Detectados** | {attempts} |
| **Acción Automatizada** | {action} |

## Enriquecimiento OSINT
| Atributo | Resultado |
| :--- | :--- |
| **Clasificación** | {osint.get('scope', 'N/A')} |
| **AbuseIPDB Score** | {osint.get('abuse_score', 'N/A')} |
| **País** | {osint.get('country', 'N/A')} |
| **ISP** | {osint.get('isp', 'N/A')} |

## Próximos Pasos Recomendados (SOC L1)
1. Verificar si la IP `{ip}` corresponde a un activo interno autorizado o a un atacante externo.
2. Revisar logs adicionales (`/var/log/auth.log` y `journalctl -k`) para descartar accesos exitosos previos al bloqueo.
3. Mantener la regla en `UFW` activa hasta confirmar el cierre del incidente.
"""
        report_path = self.reports_dir / f"{inc_id}.md"
        report_path.write_text(content, encoding="utf-8")
        self.generated_keys.add(key)
        return report_path
