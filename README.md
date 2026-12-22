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

### Estructura

* `src/it_health.py` — métricas de CPU, RAM, disco (`/`) y estado de servicios `systemd` (`ssh.socket`, `ufw`).
* `src/soc_detector.py` — análisis de `/var/log/auth.log` con Regex y mapeo a MITRE ATT&CK (`T1110`).
* `src/responder.py` — verificación de `allowlist`, modo simulación y bloqueo prioritario (`ufw insert 1 deny`).
* `src/main.py` — dashboard en vivo con `rich.live`.
* `config/config.yaml` — umbrales, rutas de logs, intervalos y `allowlist`.

### Roadmap

* [x] Monitoreo de sistema y servicios `systemd` (`ssh.socket`, `ufw`).
* [x] Detección de fuerza bruta SSH (`T1110`) sobre `/var/log/auth.log`.
* [x] Motor de respuesta con `allowlist`, modo simulación y bloqueo vía `UFW`.
* [x] Dashboard SOC L1 en tiempo real.
* [ ] Enriquecimiento OSINT con API de AbuseIPDB.
* [ ] Registro de incidentes en JSON (`logs/incidents.json`).
* [ ] Detección de escaneo de puertos (`MITRE T1046`).
