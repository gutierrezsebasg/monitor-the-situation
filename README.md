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

Agente modular en Python para monitoreo de salud TI (`IT Ops`) y detección/respuesta ante intrusiones (`SOC L1`) sobre Ubuntu Server. Validado en laboratorio controlado frente a ataques de fuerza bruta SSH lanzados desde Kali Purple.

```text
Kali Purple ──(SSH Brute Force)──▶ mts-server (/var/log/auth.log)
                                        │
        ┌───────────────────────────────┼───────────────────────────────┐
        ▼                               ▼                               ▼
  src/it_health.py               src/soc_detector.py              src/responder.py
  CPU, RAM, disco, systemd       Regex + MITRE T1110              allowlist + UFW deny
        └───────────────────────────────┼───────────────────────────────┘
                                        ▼
                                   src/main.py (rich.live)
```

Tres estados de respuesta en el motor de defensa: `ALLOWLISTED`, `SIMULADO` y `BLOQUEADA (UFW)`. Si `auto_block` está desactivado en `config/config.yaml`, el agente registra y clasifica la alerta sin modificar reglas del firewall.

<p>
  <img src="assets/demo-terminal.svg" alt="Monitor the Situation live terminal demo" width="100%" />
</p>

**Estado:** en desarrollo activo (`v0.2`). Python 3.12+, Ubuntu Server LTS. Captura real del laboratorio disponible en [`assets/demo-live.png`](assets/demo-live.png).

### Requisitos

* Ubuntu Server LTS con `systemd`, `ufw` habilitado y `/var/log/auth.log` activo (`rsyslog`).
* Python 3.12+ y permisos `sudo` (necesarios para leer logs de autenticación y aplicar reglas en `UFW`).

### Quickstart

```bash
git clone [https://github.com/gutierrezsebasg/monitor-the-situation.git](https://github.com/gutierrezsebasg/monitor-the-situation.git)
cd monitor-the-situation
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Requiere sudo para leer /var/log/auth.log y gestionar reglas UFW
sudo venv/bin/python3 src/main.py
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

responder:
  auto_block: false
  allowlist:
    - 127.0.0.1
    - 192.168.1.10
```

### Estructura

* `src/it_health.py` — métricas de CPU, RAM, disco (`/`) y estado de servicios `systemd` (`ssh.socket`, `ufw`).
* `src/soc_detector.py` — análisis de `/var/log/auth.log` con Regex y mapeo a MITRE ATT&CK (`T1110`).
* `src/responder.py` — verificación de `allowlist`, modo simulación y bloqueo prioritario (`ufw insert 1 deny`).
* `src/main.py` — dashboard en vivo con `rich.live`.
* `config/config.yaml` — umbrales, rutas de logs, intervalos y `allowlist`.

### Limitaciones

* **Entorno de laboratorio:** diseñado para aprendizaje y validación en redes aisladas; no es un reemplazo de soluciones de producción como Fail2ban o Wazuh.
* **Privilegios elevados:** requiere ejecución con `sudo` para leer `/var/log/auth.log` y modificar reglas en `UFW`.
* **Bloqueo por IP única:** las reglas `ufw deny` mitigan ataques desde un origen puntual, pero no frenan ataques distribuidos (botnets) ni spoofing a nivel de red.
* **Riesgo de auto-bloqueo:** antes de activar `auto_block: true`, es obligatorio registrar la IP de administración en `allowlist`.

### Roadmap

**Fase 1 y 2 — Core IT Ops & SOC L1 (Completada)**
* [x] Monitoreo de sistema y servicios `systemd` (`ssh.socket`, `ufw`).
* [x] Detección de fuerza bruta SSH (`T1110`) sobre `/var/log/auth.log`.
* [x] Motor de respuesta con `allowlist`, modo simulación y bloqueo vía `UFW`.
* [x] Dashboard SOC L1 en tiempo real (`rich.live`).

**Fase 3 — Threat Intelligence y Detección Avanzada**
* [ ] Enriquecimiento OSINT con API de AbuseIPDB.
* [ ] Registro estructurado de incidentes en JSON (`logs/incidents.json`).
* [ ] Detección de escaneo de puertos (`MITRE T1046`) sobre `/var/log/ufw.log`.
* [ ] Pruebas de bloqueo activo (`auto_block: true`) documentadas.

**Fase 4 — AI Purple Team (Red Agent vs. Blue Agent)**
* [ ] Analista SOC L1 con IA (`blue_ai_analyst.py`) para triage automático sobre `logs/incidents.json`.
* [ ] Correlación multi-log para detectar ataques adaptativos y *low-and-slow*.
* [ ] Simulador ofensivo asistido por IA (`red_agent_sim.py`) ejecutado desde Kali Purple.
* [ ] Medición automática de métricas SOC: **MTTD** (tiempo de detección) y **MTTR** (tiempo de respuesta).
