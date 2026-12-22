<p align="center">
  <img src="assets/banner.svg" alt="Monitor the Situation Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-6d28d9?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Ubuntu_Server-LTS-4c1d95?style=for-the-badge&logo=ubuntu&logoColor=white" />
  <img src="https://img.shields.io/badge/Kali_Purple-Red_Team_Lab-5b21b6?style=for-the-badge&logo=kalilinux&logoColor=white" />
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1110-7c3aed?style=for-the-badge" />
  <img src="https://img.shields.io/badge/License-MIT-2e1065?style=for-the-badge" />
</p>

---

## Descripción del Proyecto

**Monitor the Situation** es un agente modular en Python orientado a operaciones **IT Ops** y **SOC L1** sobre **Ubuntu Server**. Combina monitoreo de salud del sistema en tiempo real, detección de intrusiones basada en logs y respuesta automatizada a nivel de firewall (`UFW`).

Todo el flujo ha sido probado y validado en un laboratorio controlado ejecutando ataques reales de fuerza bruta SSH desde **Kali Purple** contra un servidor objetivo (`mts-server`).

---

## Demo en Vivo

<p align="center">
  <img src="assets/demo-live.png" alt="Monitor the Situation Live Demo" width="95%" />
</p>

> **Arriba (`mts-server`):** Dashboard en tiempo real con `rich` supervisando CPU, RAM, disco y servicios (`ssh.socket`, `ufw`), mientras detecta **7 intentos fallidos de SSH** (`T1110 - Brute Force`).  
> **Abajo (`Kali Purple`):** Simulación de ataque en vivo generando alertas al instante.

---

## Arquitectura y Flujo

```text
[Kali Purple (Atacante)] ──(SSH Brute Force)──▶ [Ubuntu Server (mts-server)]
                                                        │
                                                        ▼
                                            /var/log/auth.log
                                                        │
                     ┌──────────────────────────────────┴──────────────────────────────────┐
                     ▼                                  ▼                                  ▼
             src/it_health.py                  src/soc_detector.py                src/responder.py
         (CPU, RAM, Disco, systemd)          (Regex + MITRE T1110)            (Allowlist + UFW Deny)
                     └──────────────────────────────────┬──────────────────────────────────┘
                                                        ▼
                                                   src/main.py
                                          (Dashboard SOC L1 en Vivo)
```

---

## Estructura del Repositorio

| Archivo | Rol dentro del sistema |
| :--- | :--- |
| `src/it_health.py` | Obtiene métricas de CPU, RAM, disco (`/`) y verifica servicios `systemd` (`ssh.socket`, `ufw`). |
| `src/soc_detector.py` | Analiza `/var/log/auth.log` con Regex, cuenta intentos fallidos por IP y clasifica alertas bajo **MITRE ATT&CK (`T1110`)**. |
| `src/responder.py` | Motor de defensa con protección `allowlist`, modo simulación (`auto_block`) y bloqueo prioritario (`ufw insert 1 deny`). |
| `src/main.py` | Orquestador principal que integra los 3 módulos en un dashboard en vivo (`rich.live`). |
| `config/config.yaml` | Archivo central de configuración (umbrales, rutas de logs, intervalos y `allowlist`). |
| `assets/` | Banner SVG animado y capturas de pruebas en laboratorio. |

---

## Instalación y Uso

```bash
# 1. Clonar el repositorio
git clone [https://github.com/gutierrezsebasg/monitor-the-situation.git](https://github.com/gutierrezsebasg/monitor-the-situation.git)
cd monitor-the-situation

# 2. Crear y activar el entorno virtual
python3 -m venv venv
source venv/bin/activate

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Ejecutar el dashboard en vivo (requiere sudo para /var/log/auth.log y UFW)
sudo venv/bin/python3 src/main.py
```

---

## Roadmap del Proyecto

### Fase 1: Infraestructura y Monitoreo IT (Completada)
- [x] Configuración de laboratorio aislado (**Ubuntu Server LTS** + **Kali Purple**).
- [x] Módulo `it_health.py` para CPU, RAM, Disco y estado de `ssh.socket` y `ufw`.
- [x] Configuración centralizada mediante `config/config.yaml`.

### Fase 2: Detección SOC L1 y Respuesta Automatizada (Completada)
- [x] Detector Regex sobre `/var/log/auth.log` mapeado a **MITRE ATT&CK `T1110` (Brute Force)**.
- [x] Motor de respuesta `responder.py` con `allowlist`, modo simulación y reglas prioritarias en `UFW`.
- [x] Dashboard en tiempo real (`main.py`) validado con ataque en vivo.

### Fase 3: Threat Intelligence y Forense (En progreso)
- [ ] Integración con **AbuseIPDB API** para enriquecimiento OSINT y puntaje de riesgo por IP.
- [ ] Registro estructurado de incidentes en **JSON** (`logs/incidents.json`).
- [ ] Detección de escaneo de puertos (**MITRE ATT&CK `T1046`**).
- [ ] Pruebas de bloqueo activo (`auto_block: true`) documentadas con evidencia de mitigación.

---

<p align="center">
  Desarrollado por <a href="https://github.com/gutierrezsebasg"><strong>Sebastian Gutierrez</strong></a> • Laboratorio SOC L1 & Linux Hardening
</p>
