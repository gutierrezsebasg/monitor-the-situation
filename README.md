```text
███╗   ███╗████████╗███████╗
████╗ ████║╚══██╔══╝██╔════╝
██╔████╔██║   ██║   ███████╗
██║╚██╔╝██║   ██║   ╚════██║
██║ ╚═╝ ██║   ██║   ███████║
╚═╝     ╚═╝   ╚═╝   ╚══════╝

Monitor the Situation · SOC L1 & IT Health Agent for Ubuntu Server
```

## Monitor the Situation

Agente modular en Python para monitoreo de salud TI (`IT Ops`) y detección, enriquecimiento, respuesta automatizada y triaje ejecutivo ante intrusiones (`SOC L1`) sobre Ubuntu Server. Validado en laboratorio controlado frente a ataques de fuerza bruta SSH (`T1110`), escaneo de puertos (`T1046`), accesos SSH fuera de allowlist (`T1078`) y creación de cuentas locales (`T1136`) lanzados desde Kali Purple.

```text
               Kali Purple (T1110 / T1046 / T1078 / T1136)
                                   │
                                   ▼
             mts-server (/var/log/auth.log, /var/log/ufw.log)
                                   │
       ┌────────────────┬──────────┴─────────┬───────────────────┐
       ▼                ▼                    ▼                   ▼
 it_health.py    soc_detector.py    osint_enrichment.py    responder.py
 CPU/RAM/disco   4 reglas MITRE       LAN + AbuseIPDB      allowlist/UFW
       │                │                    │                   │
       │                └─────────┬──────────┴─────────┬─────────┘
       │                          ▼                    ▼
       │                 incident_logger.py   report_generator.py
       │                    SQLite + JSON       INC-YYYY-NNN.md
       │                          │                    │
       └────────────┬─────────────┴───────────────┬────┘
                    ▼                             ▼
        src/main.py (rich.live)       src/daemon.py (systemd)

─── Análisis bajo demanda (módulo independiente) ───────────────────────
logs/incidents.db ──▶ src/blue_ai_analyst.py ──▶ SOC-EXECUTIVE-BRIEF.md
                      (MTTD/MTTR est. + Triaje local / IA opc.)
```

Tres estados de respuesta en el motor de defensa: `ALLOWLISTED`, `SIMULADO` y `BLOQUEADA (UFW)`. Si `auto_block` está desactivado en `config/config.yaml`, el agente clasifica, enriquece y registra el incidente sin modificar reglas del firewall.

<p>
  <img src="assets/demo-terminal.svg" alt="Monitor the Situation live terminal dashboard" width="100%" />
</p>

<p>
  <img src="assets/demo-ai-analyst.svg" alt="Blue AI Analyst MTTD MTTR and Executive Triage" width="100%" />
</p>

**Estado:** `v1.4` operativa (Fase 4). Python 3.12+, Ubuntu Server LTS. Reportes de ejemplo: [`INC-2026-001.md`](reports/INC-2026-001.md) · [`SOC-EXECUTIVE-BRIEF.md`](reports/SOC-EXECUTIVE-BRIEF.md).

### Requisitos

* Ubuntu Server LTS con `systemd`, `ufw` habilitado, `sqlite3` y logs activos (`/var/log/auth.log`, `/var/log/ufw.log` o `journalctl -k`).
* Python 3.12+ y permisos `sudo` (necesarios para leer logs del sistema y aplicar reglas prioritarias en `UFW`).
* *(Opcional)* `ABUSEIPDB_API_KEY` para enriquecimiento OSINT de IPs públicas.
* *(Opcional)* `GEMINI_API_KEY` únicamente si se desea que la API de Gemini redacte el párrafo de resumen ejecutivo en `src/blue_ai_analyst.py` a partir de los KPIs ya calculados. No es necesaria para detectar, bloquear ni generar el briefing: por defecto el módulo usa un motor local de reglas deterministas.

### Quickstart

```bash
git clone https://github.com/gutierrezsebasg/monitor-the-situation.git
cd monitor-the-situation
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# (Opcional) Consultas OSINT externas y redacción del resumen ejecutivo vía Gemini API
export ABUSEIPDB_API_KEY="tu_api_key"
export GEMINI_API_KEY="tu_api_key"

# Modo interactivo (sudo -E conserva ABUSEIPDB_API_KEY y habilita lectura de logs/UFW)
sudo -E venv/bin/python3 src/main.py

# Generar métricas estimadas MTTD/MTTR y briefing ejecutivo SOC L1 (funciona sin API key)
venv/bin/python3 src/blue_ai_analyst.py
```

#### Despliegue como servicio `systemd` (`src/daemon.py`)

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now monitor-the-situation
sudo systemctl status monitor-the-situation --no-pager
```

### Configuración (`config/config.yaml`)

```yaml
monitor:
  refresh_seconds: 5
  services:
    - ssh.socket
    - ufw

soc:
  auth_log_path: /var/log/auth.log
  failed_attempts_threshold: 5
  ufw_log_path: /var/log/ufw.log
  port_scan_threshold: 10

responder:
  auto_block: true
  allowlist:
    - 127.0.0.1
```

### Estructura

* `src/it_health.py` — métricas de CPU, RAM, disco (`/`) y estado de servicios `systemd` (`ssh.socket`, `ufw`).
* `src/soc_detector.py` — análisis de `/var/log/auth.log` (`T1110`, `T1078`, `T1136`) y `/var/log/ufw.log` con fallback a `journalctl -k` (`T1046`).
* `src/osint_enrichment.py` — clasificación de redes privadas (`LAN / Lab`) y consulta con caché a la API de AbuseIPDB para IPs públicas.
* `src/responder.py` — verificación de `allowlist`, modo simulación y bloqueo prioritario (`ufw insert 1 deny`).
* `src/incident_logger.py` — persistencia dual en SQLite (`logs/incidents.db`) y JSON (`logs/incidents.json`) con deduplicación por sesión.
* `src/report_generator.py` — generación automática de reportes SOC L1 en Markdown (`reports/INC-YYYY-NNN.md`).
* `src/blue_ai_analyst.py` — módulo independiente (bajo demanda) que lee `logs/incidents.db`, calcula tasa de contención, estima KPIs operativos (**MTTD / MTTR**) y genera el resumen ejecutivo en `reports/SOC-EXECUTIVE-BRIEF.md`. Por defecto usa reglas locales deterministas; solo llama a Gemini API para redactar ese texto si existe `GEMINI_API_KEY`.
* `src/main.py` — dashboard interactivo en vivo con `rich.live`.
* `src/daemon.py` — ejecución desatendida en segundo plano gestionada por `systemd`.
* `config/config.yaml` — umbrales de detección, rutas de logs, intervalos y `allowlist`.

### Evidencias Reales de Laboratorio

<details>
<summary>Ver capturas reales de validación (Dashboard, Analista SOC, SQLite y systemd)</summary>

#### 1. Dashboard en vivo (IT Health + MITRE T1110 / T1046 / T1078 / T1136 + OSINT + UFW)
![Dashboard en vivo](assets/dashboard-live.png)

#### 2. Analista SOC L1 + Métricas MTTD / MTTR (`src/blue_ai_analyst.py`)
Ejecutado sin API key externa, utilizando el motor local determinista (`Motor Local SOC L1 (Fallback)`).

![Analista SOC L1 y métricas MTTD MTTR](assets/ai-analyst-brief.png)

#### 3. Persistencia de incidentes en SQLite (`logs/incidents.db`)
![Evidencia SQLite](assets/sqlite-evidence.png)

#### 4. Servicio `systemd` activo en Ubuntu Server
![Estado systemd](assets/systemd-status.png)

</details>

### Matriz de Detección (MITRE ATT&CK)

| Técnica | Táctica | Fuente de Telemetría | Lógica / Umbral | Acción Automatizada |
| :--- | :--- | :--- | :--- | :--- |
| **`T1110`** Brute Force | Credential Access | `/var/log/auth.log` | `>= 5` intentos SSH fallidos por IP | `ufw insert 1 deny` + OSINT + Reporte |
| **`T1046`** Network Service Discovery | Discovery | `/var/log/ufw.log` / `journalctl -k` | `>= 10` puertos distintos sondeados | `ufw insert 1 deny` + OSINT + Reporte |
| **`T1078`** Valid Accounts | Initial Access / Defense Evasion | `/var/log/auth.log` | Login SSH exitoso fuera de `allowlist` | Alerta + Bloqueo UFW + Reporte |
| **`T1136`** Create Account | Persistence | `/var/log/auth.log` | Detección de `useradd` local | Alerta crítica (`ALLOWLISTED` en `127.0.0.1`) |

> **Nota sobre `T1136`:** al ser un evento local sin IP de origen, el detector asigna `127.0.0.1` y la `allowlist` evita que `UFW` bloquee la interfaz *loopback*; el incidente igualmente se registra en `SQLite`/`JSON` y se marca como crítico en el briefing ejecutivo.

### Decisiones de Ingeniería

* **Núcleo de detección y contención 100% determinista (sin IA):** `it_health.py`, `soc_detector.py`, `osint_enrichment.py`, `responder.py`, `incident_logger.py` y `report_generator.py` operan íntegramente con expresiones regulares, umbrales configurables, consultas locales y reglas de firewall. No dependen de ningún modelo de IA para clasificar incidentes ni decidir bloqueos.
* **Reglas prioritarias en UFW (`insert 1`):** los bloqueos se inyectan en la posición `1` del firewall para garantizar que el `DENY` se evalúe antes que cualquier regla `ALLOW` existente (como el puerto `22/tcp`).
* **Analista desacoplado (`blue_ai_analyst.py`):** se ejecuta bajo demanda leyendo directamente `logs/incidents.db` en lugar de correr dentro del ciclo en vivo de `main.py` o `daemon.py`. Así la detección y el bloqueo en `UFW` no quedan expuestos a latencias, *rate limits* o caídas de servicios externos.
* **Triaje local por defecto (Gemini API estrictamente opcional):** en `src/blue_ai_analyst.py`, `GEMINI_API_KEY` solo reemplaza la redacción de las 4–5 líneas del resumen ejecutivo usando los KPIs ya calculados en `SQLite`. Si no hay clave o conectividad (redes *air-gapped*), el motor determinista local cubre el ciclo completo — y es el modo con el que se generaron las evidencias publicadas (`Motor Local SOC L1 (Fallback)`).
* **Persistencia dual (SQLite + JSON):** SQLite (`logs/incidents.db`) permite consultas rápidas y cálculo de KPIs operativos, mientras que JSON (`logs/incidents.json`) facilita la exportación o ingesta futura en un SIEM externo.
* **Cero dependencias pesadas en red:** las consultas opcionales a AbuseIPDB y Gemini se realizan con `urllib` de la biblioteca estándar de Python para mantener el agente liviano.

### Runbook de Operación SOC

Comandos frecuentes para operación diaria y manejo de falsos positivos:

```bash
# Ver logs en tiempo real del servicio systemd
sudo journalctl -u monitor-the-situation -f

# Auditar los últimos incidentes registrados en SQLite
sqlite3 logs/incidents.db "SELECT id, timestamp_utc, source_ip, mitre_technique, action FROM incidents ORDER BY id DESC LIMIT 10;"

# Revertir un bloqueo en UFW (manejo de falso positivo)
sudo ufw status numbered
sudo ufw delete deny from <IP_A_DESBLOQUEAR>
```

### Limitaciones

* **Entorno de laboratorio:** diseñado para validación técnica y operación en redes aisladas; no reemplaza plataformas de producción como Wazuh o CrowdSec.
* **Privilegios elevados:** requiere ejecución con `sudo` (o servicio `systemd` como `root`) para leer `/var/log/auth.log` y gestionar reglas en `UFW`.
* **Bloqueo por IP única:** las reglas `ufw deny` mitigan ataques desde un origen puntual, pero no frenan ataques distribuidos (botnets) ni spoofing a nivel de red.
* **Riesgo de auto-bloqueo:** antes de activar `auto_block: true`, es obligatorio registrar la IP de administración en `allowlist`.
* **MTTD y MTTR estimados (no medidos por delta de *timestamps*):** `src/blue_ai_analyst.py` estima el **MTTD** como la latencia media del ciclo de *polling* (`refresh_seconds / 2`, es decir, `2.5s` con intervalo de `5s`) y asigna `0.5s` como referencia de **MTTR** cuando existen bloqueos activos vía `UFW`. No calcula todavía la diferencia exacta entre el *timestamp* original del evento en el log y el instante en que se ejecuta la regla de firewall.
* **Sin alertas por Webhook (Discord / Telegram):** esta integración queda fuera del alcance actual de `v1.4` y permanece sin marcar en el Roadmap de forma intencional. Para un agente de laboratorio sobre un único servidor, la detección local, el bloqueo en `UFW`, la persistencia en `SQLite`/`JSON` y los reportes Markdown cubren el ciclo completo sin sumar dependencias de plataformas externas, gestión adicional de tokens/URLs sensibles ni ruido de notificaciones. Si el proyecto llegara a monitorear múltiples hosts remotos, tendría sentido incorporar esa capa.

### Roadmap

**Fase 1 y 2 — Core IT Ops & SOC L1 (Completada)**
* [x] Monitoreo de sistema y servicios `systemd` (`ssh.socket`, `ufw`).
* [x] Detección de fuerza bruta SSH (`T1110`) sobre `/var/log/auth.log`.
* [x] Motor de respuesta con `allowlist`, modo simulación y bloqueo vía `UFW`.
* [x] Dashboard SOC L1 en tiempo real (`rich.live`).

**Fase 3 — Threat Intelligence, Persistencia y Daemon (Completada)**
* [x] Enriquecimiento OSINT con clasificación LAN/Lab y API de AbuseIPDB.
* [x] Persistencia dual en SQLite (`logs/incidents.db`) y JSON (`logs/incidents.json`).
* [x] Detección de escaneo de puertos (`MITRE T1046`) sobre `/var/log/ufw.log` / `journalctl -k`.
* [x] Generación automática de reportes SOC L1 en Markdown (`reports/INC-YYYY-NNN.md`).
* [x] Despliegue en segundo plano como servicio `systemd` (`src/daemon.py`).

**Fase 4 — Reglas Host-Based, Triaje Ejecutivo y Notificaciones (Core completado; Webhooks diferidos)**
* [x] Integración de OSINT y reportes automáticos dentro de `src/daemon.py`.
* [x] Nuevas detecciones host-based: `T1136` (creación de usuarios) y `T1078` (accesos SSH exitosos fuera de `allowlist`).
* [x] Analista SOC L1 independiente (`blue_ai_analyst.py`) con estimación operativa de **MTTD** / **MTTR** y triaje local determinista (resumen vía Gemini API opcional) (`reports/SOC-EXECUTIVE-BRIEF.md`).
* [ ] Alertas en tiempo real vía Webhook (Discord / Telegram) al aplicar bloqueos UFW — *(fuera del alcance actual de `v1.4`; ver [Limitaciones](#limitaciones))*.

---

### Licencia y Autor

Distribuido bajo licencia **MIT**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.

Desarrollado por **Sebastián Gutiérrez** · [GitHub](https://github.com/gutierrezsebasg)
