<div align="center">

<img src="docs/images/logo.png" alt="Cerberus logo" width="150" />

# CERBERUS

### Distributed Honeypot Platform for Intrusion Detection & Threat Intelligence

*Lure attackers. Capture their behavior. Alert in real time.*

<br/>

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?style=for-the-badge&logo=grafana&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)

[Overview](#overview) · [Architecture](#architecture) · [Quick Start](#quick-start) · [API](#api-reference) · [Dashboards](#grafana-dashboards-and-alerts) · [Roadmap](#roadmap)

<br/>

<img src="docs/images/dashboard.png" alt="Cerberus Security Operations Center dashboard" width="900" />

</div>

---

## Overview

**Cerberus** is a full-stack honeypot and security-event monitoring platform. It deploys decoy services that look like real, exposed infrastructure, records everything an attacker does, and streams the intelligence to a central API that stores, classifies and escalates it.

The name comes from the three-headed guardian of Greek mythology: one platform watching several entry points at once.

Cerberus was built as a Final Year Project (PFA) during an internship at **Infosat SARL** (Agadir, Morocco).

### Why a hybrid honeypot?

| | Low interaction | High interaction |
|---|---|---|
| **Implementation** | Custom Python sensors | Cowrie + bridge |
| **Behavior** | Always rejects authentication | Accepts login, simulates a shell |
| **Captures** | Credentials, source, volume | Credentials, commands, downloaded files |
| **Risk** | Minimal, nothing real is exposed | Contained, fully simulated environment |
| **Best for** | Detecting scans and brute-force at scale | Understanding attacker intent |

Cerberus combines both: lightweight sensors give broad coverage, while Cowrie gives depth when an attacker gets "inside".

---

## Key Features

- **Multi-protocol decoys**: SSH, HTTP (branded admin portal) and SMTP sensors
- **High-interaction capture**: Cowrie sessions ingested through a log bridge
- **Per-IP sliding-window detection** with automatic temporary blocking
- **GeoIP enrichment** of every attacker IP
- **Severity model** (`low`, `medium`, `high`, `shell`) driving how alerts are sent
- **Consolidated HTML email alerts**: one report per attack, not one per attempt
- **Idempotent ingestion**: duplicate events are ignored at the database level
- **Provisioned Grafana**: datasource, dashboards and alert rules as code
- **Local-time reporting**: alert timestamps rendered in the Africa/Casablanca timezone

---

## Architecture

```mermaid
flowchart LR
    ATK(["Attacker / Botnet"])

    subgraph SENSORS["Sensor Layer"]
        direction TB
        SSH["SSH Sensor<br/>Paramiko · :2222"]
        HTTP["HTTP Sensor<br/>Flask · :8080"]
        SMTP["SMTP Sensor<br/>Sockets · :2525"]
        COW["Cowrie<br/>High interaction"]
        BR["Cowrie Bridge<br/>Log parser"]
        COW --> BR
    end

    subgraph CORE["Core Layer"]
        API["Core API<br/>Go · Gin"]
    end

    subgraph DATA["Data and Visualization Layer"]
        DB[("PostgreSQL<br/>TimescaleDB-ready")]
        GRAF["Grafana<br/>Dashboards and Alerts"]
    end

    MAIL["Email Alerts<br/>Gmail SMTP"]

    ATK --> SSH & HTTP & SMTP & COW
    SSH & HTTP & SMTP & BR -->|"JSON events"| API
    API --> DB
    API --> MAIL
    DB --> GRAF
```

| Layer | Responsibility |
|---|---|
| **Sensors** | Simulate vulnerable services, capture attacker activity, enforce per-IP blocking, enrich with GeoIP, forward structured events |
| **Core API** | Validate and persist events, decide the alert strategy from the severity level, dispatch notifications |
| **Data and Visualization** | Store events, visualize attack patterns, evaluate alert rules |

### Event lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor A as Attacker
    participant S as Sensor
    participant API as Core API
    participant DB as PostgreSQL
    participant T as Security Team

    A->>S: Login attempt (username / password)
    S->>S: GeoIP lookup + sliding-window check
    S->>API: POST /api/v1/ingest (JSON event)
    API->>DB: INSERT INTO security_events
    API-->>T: Email alert (based on severity)
    S-->>A: Authentication failed
    Note over S,A: After N attempts the source IP is temporarily blocked
```

---

## Sensors

| Sensor | Protocol | Port | Technology | Interaction | Blocking policy |
|---|---|---|---|---|---|
| `sensors/ssh` | SSH | 2222 | Python, Paramiko | Low | 3 attempts / 5 min, 2 min block |
| `sensors/http` | HTTP | 8080 | Python, Flask | Low | 5 attempts / 2 min, 2 min block |
| `sensors/smtp` | SMTP | 2525 | Python, raw sockets | Low | 3 attempts / 5 min, 2 min block |
| `sensors/cowrie-bridge` | SSH / Telnet | n/a | Python (log tailing) | High | n/a |

All thresholds are plain constants at the top of each sensor (`MAX_ATTEMPTS`, `WINDOW_SECONDS`, `BLOCK_SECONDS`).

**HTTP sensor:** serves a modern, enterprise-branded admin login page and rejects every credential.

**SMTP sensor:** advertises `AUTH LOGIN` and `AUTH PLAIN`, decodes the credentials and records the `MAIL FROM`, `RCPT TO` and `DATA` content of the session, then emits a single event per session.

**Cowrie bridge:** tails the Cowrie JSON log, tracks sessions, extracts commands and downloaded files, and survives log rotation by persisting its read position.

---

## Severity Model and Alerting

| Level | Meaning | Notification |
|---|---|---|
| `low` | Isolated attempt or short session | Stored and aggregated, no immediate email |
| `medium` | High-interaction session with notable activity | Session report email |
| `high` | Brute-force threshold reached (IP blocked) or files dropped | One consolidated email listing every attempt |
| `shell` | Attacker obtained a shell on the high-interaction honeypot | Immediate **Shell Access Granted** alert |

---

## Data Model

```mermaid
erDiagram
    SECURITY_EVENTS {
        uuid event_id PK
        datetime timestamp
        string sensor_id
        string sensor_location
        string source_ip
        string attacker_country
        string vector
        string interaction_level
        string username_attempted
        string password_attempted
        jsonb commands_executed
        jsonb files_dropped
    }
    USERS {
        string email
    }
```

`security_events` holds every captured event. `users` holds the email addresses that receive alerts.

---

## Tech Stack

| Layer | Technology |
|---|---|
| SSH sensor | Python 3, Paramiko |
| HTTP sensor | Python 3, Flask |
| SMTP sensor | Python 3, sockets |
| High-interaction honeypot | Cowrie |
| Core API | Go, Gin, pgx/v5, gomail |
| Database | PostgreSQL (TimescaleDB-ready) |
| Monitoring | Grafana (provisioned via YAML) |
| Notifications | Gmail SMTP (HTML templates) |
| GeoIP | ip-api.com |

---

## Project Structure

```
cerberus-honeypot/
├── core-api/
│   ├── main.go                  # API, event handling, email templates
│   ├── go.mod
│   └── go.sum
├── sensors/
│   ├── ssh/main.py              # SSH honeypot (Paramiko)
│   ├── http/main.py             # HTTP honeypot (Flask)
│   ├── smtp/main.py             # SMTP honeypot
│   └── cowrie-bridge/bridge.py  # Cowrie log to Core API bridge
├── database-schema/schema.sql   # PostgreSQL schema
├── infrastructure/init-db.sql   # Database initialization
├── grafana/provisioning/
│   ├── alerting/                # Alert rules (YAML)
│   └── datasources/             # PostgreSQL datasource
├── docs/images/                 # Logo and screenshots
├── .env.example
└── README.md
```

---

## Quick Start

### Prerequisites

- Go, Python 3, PostgreSQL 14+, Grafana
- A Gmail account with an **App Password** (for email alerts)
- [Cowrie](https://github.com/cowrie/cowrie) (optional, for high interaction)

```bash
git clone https://github.com/YOUR_USERNAME/cerberus-honeypot.git
cd cerberus-honeypot
```

### 1. Database

```bash
psql -U postgres -c "CREATE DATABASE cerberus_db;"
psql -U postgres -d cerberus_db -f infrastructure/init-db.sql
psql -U postgres -d cerberus_db -f database-schema/schema.sql
```

Register at least one alert recipient (adjust if your schema has more required columns):

```sql
INSERT INTO public.users (email) VALUES ('you@example.com');
```

### 2. Core API

```bash
cd core-api
cp ../.env.example .env      # then edit your values
go mod download
go run main.go               # listens on :8000
```

### 3. Sensors

Run each sensor in its own terminal:

```bash
cd sensors/ssh  && pip install paramiko requests && python3 main.py
cd sensors/http && pip install flask requests    && python3 main.py
cd sensors/smtp && pip install requests          && python3 main.py
```

> On Kali / Debian, use a virtual environment (`python3 -m venv .venv`) or add `--break-system-packages`.

### 4. Cowrie bridge (optional)

Install and start Cowrie, set `COWRIE_LOG` in `sensors/cowrie-bridge/bridge.py` to your `cowrie.json` path, then:

```bash
cd sensors/cowrie-bridge
pip install requests
python3 bridge.py
```

### 5. Grafana

Point Grafana's provisioning directory to `grafana/provisioning/` and restart it. Then update the `datasourceUid` in `grafana/provisioning/alerting/*.yaml` so it matches the UID of your PostgreSQL datasource:

```bash
curl -s http://admin:admin@localhost:3000/api/datasources | python3 -m json.tool | grep -E "uid|name"
```

---

## Configuration

**Core API** (`core-api/.env`)

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string |
| `EMAIL` | Sender Gmail address |
| `APP_PASSWORD` | Gmail App Password (not your account password) |

**Sensors** (constants at the top of each `main.py`)

| Constant | Description |
|---|---|
| `API_URL` / `HEALTH_URL` | Core API endpoints |
| `SENSOR_ID` / `SENSOR_LOCATION` | Identity and location reported in every event |
| `PORT` | Listening port |
| `MAX_ATTEMPTS` / `WINDOW_SECONDS` / `BLOCK_SECONDS` | Detection and blocking policy |

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `POST` | `/api/v1/ingest` | Ingest a security event from a sensor |

### Event schema

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp": "2026-08-12T20:40:20Z",
  "sensor_id": "ssh-ma-1",
  "sensor_location": "Agadir",
  "source_ip": "45.33.32.156",
  "attacker_country": "United States",
  "vector": "ssh",
  "interaction_level": "low",
  "payload": {
    "username_attempted": "root",
    "password_attempted": "admin123",
    "commands_executed": [],
    "files_dropped": []
  }
}
```

`vector` is one of `ssh`, `http`, `smtp`. `interaction_level` is one of `low`, `medium`, `high`, `shell`.

---

## Grafana Dashboards and Alerts

**Cerberus Security Operations Center** dashboard:

| Panel | Purpose |
|---|---|
| Total Events (24h) | Overall activity volume |
| Unique Attackers (24h) | Diversity of attack sources |
| Shell Access Granted (24h) | Most critical indicator, turns red above zero |
| Attack Timeline by Protocol | Event volume over time per vector |
| Threat Severity Distribution | Share of low / medium / high / shell events |
| Recent Security Events | Live table of the latest captured events |

**Provisioned alert rules**

| Alert | Condition | Interval |
|---|---|---|
| SSH Brute-Force | More than 3 SSH attempts from one IP in 5 minutes | 1 min |
| Traffic Spike | Current rate above 3x the hourly baseline | 5 min |
| Multi-Service Attack | Same IP hitting more than one vector in 10 minutes | 10 min |

---

## Testing and Validation

Run these only against your own lab.

```bash
# SSH brute-force
hydra -l root -P passwords.txt -s 2222 ssh://127.0.0.1

# HTTP login attempt
curl -X POST -d "username=admin&password=admin123" http://localhost:8080/

# SMTP authentication attempt
swaks --to test@example.com --from attacker@example.com \
      --server 127.0.0.1 --port 2525 \
      --auth LOGIN --auth-user admin --auth-password 123456
```

Check that events landed in the database:

```sql
SELECT vector, interaction_level, COUNT(*)
FROM security_events
GROUP BY vector, interaction_level
ORDER BY 3 DESC;
```

---

## Deployment Notes

Cerberus was validated on a cloud VM (Oracle Cloud Infrastructure) exposed to the internet. Recommendations for a public deployment:

- Expose **only** the honeypot ports; keep the Core API, database and Grafana on a private network or behind a VPN
- Move any real administrative SSH to a non-default port before exposing port 22 or 2222
- Restrict inbound rules with security lists or firewall rules, and monitor the host itself
- Run sensors as unprivileged users and keep them isolated from production systems
- Rotate the Gmail App Password and never commit `.env`

---

## Roadmap

- [ ] More decoy services (FTP, Telnet, RDP, database protocols)
- [ ] Persistent blocking through firewall integration, replacing in-memory blocking
- [ ] Threat-intelligence enrichment (IP reputation, malware sandboxing)
- [ ] SIEM export (Wazuh / ELK) for correlation with other security sources
- [ ] Authentication of sensors on the ingestion endpoint
- [ ] Docker Compose packaging and multi-region deployment

---

## Security and Ethics

> **Warning:** deploy honeypots only on networks and infrastructure you own or are explicitly authorized to monitor. Captured credentials are sensitive data; store, protect and delete them responsibly. This project is intended for **educational and defensive** purposes only.

---

## Author

**Amine El Harrab**
Cybersecurity student, PFA internship at **Infosat SARL**, Agadir, Morocco

[GitHub](https://github.com/amine-CS96) · [LinkedIn](https://www.linkedin.com/in/amine-el-harrab-a769a3362/)

---

## License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.

<div align="center">

**If this project is useful to you, consider giving it a star.**

</div>
