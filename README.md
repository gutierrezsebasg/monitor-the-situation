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

Agente modular en Python para monitoreo de salud TI (`IT Ops`) y detección, enriquecimiento y respuesta automatizada ante intrusiones (`SOC L1`) sobre Ubuntu Server. Validado en laboratorio controlado frente a ataques de fuerza bruta SSH (`T1110`) y escaneo de puertos (`T1046`) lanzados desde Kali Purple.

```text
Kali Purple ──(SSH Brute Force / Port Scan)──▶ mts-server (/var/log/auth.log, /var/log/ufw.log)
                                                       │
       ┌───────────────────────────────┬───────────────┴───────────────┬───────────────────────────────┐
       ▼                               ▼                               ▼                               ▼
src/it_health.py               src/soc_detector.py           src/osint_enrichment.py           src/responder.py
CPU, RAM, disco, systemd       Regex + MITRE T1110 / T1046   LAN/Lab + AbuseIPDB API           allowlist + UFW deny
       │                               │                               │                               │
       │                               └───────────────┬───────────────┴───────────────┬───────────────┘
       │                                               ▼                               ▼
       │                                     src/incident_logger.py          src/report_generator.py
       │                                     SQLite (.db) + JSON             Markdown (INC-YYYY-NNN.md)
       │                                               │                               │
       └───────────────────────────────────────────────┴───────────────┬───────────────┘
                                                                       ▼
                                                    ┌──────────────────┴──────────────────┐
                                                    ▼                                     ▼
                                        src/main.py (rich.live)             src/daemon.py (systemd service)
```

Tres estados de respuesta en el motor de defensa: `ALLOWLISTED`, `SIMULADO` y `BLOQUEADA (UFW)`. Si `auto_block` está desactivado en `config/config.yaml`, el agente clasifica, enriquece y registra el incidente sin modificar reglas del firewall.

<p>
  <img src="assets/dashboard-live.svg" alt="Monitor the Situation live terminal dashboard" width="100%" />
</p>

**Estado:** `v1.0` operativa (en expansión). Python 3.12+, Ubuntu Server LTS. Evidencias reales de laboratorio: [`dashboard-live.png`](assets/dashboard-live.png) · [`sqlite-evidence.png`](assets/sqlite-evidence.png) · [`systemd-status.png`](assets/systemd-status.png) · [`INC-2026-001.md`](reports/INC-2026-001.md).

### Requisitos

* Ubuntu Server LTS con `systemd`, `ufw` habilitado, `sqlite3` y logs activos (`/var/log/auth.log`, `/var/log/ufw.log` o `journalctl -k`).
* Python 3.12+ y permisos `sudo` (necesarios para leer logs del sistema y aplicar reglas prioritarias en `UFW`).
* *(Opcional)* Variable de entorno `ABUSEIPDB_API_KEY` para enriquecimiento OSINT de IPs públicas.

### Quickstart

```bash
git clone [https://github.com/gutierrezsebasg/monitor-the-situation.git](https://github.com/gutierrezsebasg/monitor-the-situation.git)
cd monitor-the-situation
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# (Opcional) Habilitar consultas OSINT externas
export ABUSEIPDB_API_KEY="tu_api_key"

# Modo interactivo (requiere sudo para lectura de logs y reglas UFW)
sudo venv/bin/python3 src/main.py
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
* `src/soc_detector.py` — análisis de `/var/log/auth.log` (`MITRE T1110`) y `/var/log/ufw.log` con fallback a `journalctl -k` (`MITRE T1046`).
* `src/osint_enrichment.py` — clasificación de redes privadas (`LAN / Lab`) y consulta con caché a la API de AbuseIPDB para IPs públicas.
* `src/responder.py` — verificación de `allowlist`, modo simulación y bloqueo prioritario (`ufw insert 1 deny`).
* `src/incident_logger.py` — persistencia dual en SQLite (`logs/incidents.db`) y JSON (`logs/incidents.json`) con deduplicación por sesión.
* `src/report_generator.py` — generación automática de reportes SOC L1 en Markdown (`reports/INC-YYYY-NNN.md`).
* `src/main.py` — dashboard interactivo en vivo con `rich.live`.
* `src/daemon.py` — ejecución desatendida en segundo plano gestionada por `systemd`.
* `config/config.yaml` — umbrales de detección, rutas de logs, intervalos y `allowlist`.

### Evidencias de Laboratorio

<details>
<summary>Ver capturas reales de validación (Dashboard, SQLite y systemd)</summary>

#### Dashboard en vivo (IT Health + MITRE T1110/T1046 + OSINT + UFW)
![Dashboard en vivo](assets/dashboard-live.png)

#### Persistencia de incidentes en SQLite (`logs/incidents.db`)
![Evidencia SQLite](assets/sqlite-evidence.png)

#### Servicio `systemd` activo en Ubuntu Server
![Estado systemd](assets/systemd-status.png)

</details>

### Limitaciones

* **Entorno de laboratorio:** diseñado para validación técnica y operación en redes aisladas; no reemplaza plataformas de producción como Wazuh o CrowdSec.
* **Privilegios elevados:** requiere ejecución con `sudo` (o servicio `systemd` como `root`) para leer `/var/log/auth.log` y gestionar reglas en `UFW`.
* **Bloqueo por IP única:** las reglas `ufw deny` mitigan ataques desde un origen puntual, pero no frenan ataques distribuidos (botnets) ni spoofing a nivel de red.
* **Riesgo de auto-bloqueo:** antes de activar `auto_block: true`, es obligatorio registrar la IP de administración en `allowlist`.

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

**Fase 4 — Notificaciones, Reglas Host-Based y AI Purple Team (Próximo)**
* [ ] Integración de OSINT y reportes automáticos dentro de `src/daemon.py`.
* [ ] Alertas en tiempo real vía Webhook (Discord / Telegram) al aplicar bloqueos UFW.
* [ ] Nuevas detecciones host-based: `T1136` (creación de usuarios) y `T1078` (accesos SSH exitosos fuera de `allowlist`).
* [ ] Analista SOC L1 con IA (`blue_ai_analyst.py`) y medición de métricas **MTTD** / **MTTR**.
