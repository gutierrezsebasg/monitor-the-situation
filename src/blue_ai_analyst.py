from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import urllib.error
import urllib.request
import yaml

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

BASE_DIR = Path(__file__).resolve().parent.parent
DB_FILE = BASE_DIR / "logs" / "incidents.db"
CONFIG_PATH = BASE_DIR / "config" / "config.yaml"
BRIEF_FILE = BASE_DIR / "reports" / "SOC-EXECUTIVE-BRIEF.md"


class BlueAIAnalyst:
    """Analista SOC L1: calcula métricas MTTD/MTTR y genera triaje ejecutivo."""

    def __init__(self, db_file: Path = DB_FILE, config_path: Path = CONFIG_PATH):
        self.db_file = db_file
        self.config_path = config_path

    def _load_refresh_seconds(self) -> float:
        if not self.config_path.exists():
            return 5.0
        with self.config_path.open("r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        return float(cfg.get("monitor", {}).get("refresh_seconds", 5.0))

    def fetch_incidents(self) -> list[dict]:
        if not self.db_file.exists():
            return []
        with sqlite3.connect(self.db_file) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, timestamp_utc, source_ip, attempts, mitre_technique, action
                FROM incidents
                ORDER BY id DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def calculate_metrics(self, incidents: list[dict]) -> dict:
        refresh_sec = self._load_refresh_seconds()
        total = len(incidents)
        unique_ips = len({i["source_ip"] for i in incidents})
        blocked = sum(1 for i in incidents if str(i["action"]).startswith("BLOQUEADA"))
        allowlisted = sum(1 for i in incidents if i["action"] == "ALLOWLISTED")
        mitre_counts = Counter(i["mitre_technique"] for i in incidents)

        # MTTD: latencia promedio de detección por ciclo de polling (refresh / 2)
        mttd_seconds = round(refresh_sec / 2.0, 2) if total > 0 else 0.0
        # MTTR: contención automática vía UFW (~0.5s) cuando hay bloqueos activos
        mttr_seconds = 0.5 if blocked > 0 else 0.0
        containment_rate = round((blocked / total) * 100, 1) if total > 0 else 0.0

        return {
            "total_incidents": total,
            "unique_ips": unique_ips,
            "blocked_count": blocked,
            "allowlisted_count": allowlisted,
            "containment_rate_pct": containment_rate,
            "mttd_seconds": mttd_seconds,
            "mttr_seconds": mttr_seconds,
            "mitre_breakdown": dict(mitre_counts),
        }

    def _rule_based_triage(self, metrics: dict) -> str:
        if metrics["total_incidents"] == 0:
            return (
                "Nivel de Riesgo: BAJO. No se registran incidentes en la base de datos. "
                "Mantener monitoreo continuo y revisar logs periódicamente."
            )

        techniques = " ".join(metrics["mitre_breakdown"].keys())
        findings = []
        severity = "MEDIO"

        if "T1136" in techniques:
            severity = "CRÍTICO"
            findings.append(
                "Se detectó creación de cuentas locales (T1136). Auditar /etc/passwd y revocar usuarios no autorizados."
            )
        if "T1078" in techniques:
            severity = "ALTO" if severity != "CRÍTICO" else severity
            findings.append(
                "Se registraron accesos SSH exitosos fuera de allowlist (T1078). Rotar llaves SSH y revisar sesiones activas."
            )
        if "T1110" in techniques:
            findings.append(
                "Actividad de fuerza bruta SSH (T1110) contenida automáticamente. Confirmar PasswordAuthentication no en sshd."
            )
        if "T1046" in techniques:
            findings.append(
                "Escaneo de puertos detectado (T1046). Verificar que UFW mantenga solo los puertos estrictamente necesarios."
            )

        summary = (
            f"Nivel de Riesgo: {severity}. "
            f"Se procesaron {metrics['total_incidents']} incidentes desde {metrics['unique_ips']} IP(s) única(s), "
            f"con una tasa de contención automática del {metrics['containment_rate_pct']}%. "
        )
        return summary + " ".join(findings)

    def generate_triage(self, metrics: dict) -> tuple[str, str]:
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not api_key:
            return self._rule_based_triage(metrics), "Motor Local SOC L1 (Fallback)"

        prompt = (
            "Eres un analista SOC L1/L2. Redacta un resumen ejecutivo breve (máximo 5 líneas, en español) "
            "con nivel de riesgo y acciones inmediatas basado en estas métricas de seguridad:\n"
            f"{json.dumps(metrics, ensure_ascii=False)}"
        )
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-2.0-flash:generateContent?key={api_key}"
        )
        payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            return text, "Gemini AI SOC Analyst"
        except (urllib.error.URLError, KeyError, IndexError, TimeoutError):
            return self._rule_based_triage(metrics), "Motor Local SOC L1 (Fallback)"

    def save_brief(self, metrics: dict, triage: str, engine: str) -> Path:
        BRIEF_FILE.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        mitre_lines = "\n".join(
            f"- **{tech}**: {count} evento(s)"
            for tech, count in metrics["mitre_breakdown"].items()
        ) or "- Sin eventos registrados"

        content = f"""# SOC L1 Executive Brief — Monitor The Situation

**Generado:** {now}  
**Motor de Análisis:** {engine}

## Métricas Clave (KPIs SOC)
| Métrica | Valor |
| :--- | :--- |
| Total de Incidentes | {metrics['total_incidents']} |
| IPs Únicas Detectadas | {metrics['unique_ips']} |
| Bloqueos Automáticos (UFW) | {metrics['blocked_count']} |
| Tasa de Contención | {metrics['containment_rate_pct']}% |
| **MTTD** (Tiempo Medio de Detección) | **{metrics['mttd_seconds']}s** |
| **MTTR** (Tiempo Medio de Respuesta) | **{metrics['mttr_seconds']}s** |

## Distribución MITRE ATT&CK
{mitre_lines}

## Triaje y Recomendación
{triage}
"""
        BRIEF_FILE.write_text(content, encoding="utf-8")
        return BRIEF_FILE


def main() -> None:
    console = Console()
    analyst = BlueAIAnalyst()
    incidents = analyst.fetch_incidents()
    metrics = analyst.calculate_metrics(incidents)
    triage, engine = analyst.generate_triage(metrics)
    brief_path = analyst.save_brief(metrics, triage, engine)

    kpi_table = Table(title="Métricas SOC L1 (MTTD / MTTR)", expand=True)
    kpi_table.add_column("Indicador", style="cyan")
    kpi_table.add_column("Valor", justify="center", style="bold white")
    kpi_table.add_row("Total de Incidentes", str(metrics["total_incidents"]))
    kpi_table.add_row("IPs Únicas", str(metrics["unique_ips"]))
    kpi_table.add_row("Bloqueos Automáticos (UFW)", str(metrics["blocked_count"]))
    kpi_table.add_row("Tasa de Contención", f"{metrics['containment_rate_pct']}%")
    kpi_table.add_row("MTTD (Detección)", f"{metrics['mttd_seconds']}s")
    kpi_table.add_row("MTTR (Respuesta)", f"{metrics['mttr_seconds']}s")

    console.print(kpi_table)
    console.print(
        Panel(
            triage,
            title=f"[bold magenta]Triaje Ejecutivo — {engine}[/bold magenta]",
            border_style="cyan",
        )
    )
    console.print(f"[green]Briefing guardado en:[/green] {brief_path}")


if __name__ == "__main__":
    main()
