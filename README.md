# Honeypot Network — Multi-Service Honeypot & Attack Behavior Analysis System

A multi-service honeypot network (SSH + HTTP) built with Go that captures attacker traffic in real time, normalizes events through a buffered Go channel pipeline, extracts Indicators of Compromise (IOCs), maps behaviors to **MITRE ATT&CK**, and visualizes results on a Web Dashboard (Go `html/template` + Chart.js).

---

## 1. System Architecture

```
                    +---------------------------+
                    |         ATTACKER          |
                    +-------------+-------------+
                                  |
               +------------------+------------------+
               |                                     |
               v                                     v
    +----------------------+              +----------------------+
    |     SSH Honeypot     |              |    HTTP Honeypot     |
    |  (Host :2222 -> 2222)|              | (Host :4488 -> 8080) |
    |   Fake Ubuntu Shell  |              |   Fake WordPress     |
    +----------+-----------+              +----------+-----------+
               |                                     |
               +------------------+------------------+
                                  | HTTP POST /api/events (X-API-Key)
                                  v
                    +---------------------------+
                    |      Backend Pipeline     |
                    |   (127.0.0.1:9090 -> 9090)|
                    |   - Ingestion (Buffer)    |
                    |   - Normalizer & Sanitize |
                    |   - IOC Extractor         |
                    |   - MITRE ATT&CK Mapper   |
                    +-------------+-------------+
                                  |
                                  v
                    +---------------------------+
                    |    PostgreSQL Database    |
                    |  (Internal :5432 only)    |
                    |   - events                |
                    |   - iocs                  |
                    |   - attack_mappings       |
                    +-------------+-------------+
                                  ^
                                  | Query data
                    +-------------+-------------+
                    |   Web Dashboard & API     |
                    |     (127.0.0.1:9090)      |
                    |   Chart.js / Go Templates |
                    +---------------------------+
```

### Core Components:
1. **SSH Honeypot (`SSH_PORT`, default `:2222`)**: Built with `golang.org/x/crypto/ssh`, emulates an OpenSSH Ubuntu 22.04 server (`ubuntu-srv-01`), logs both `password` and `keyboard-interactive` attempts plus pre-auth probes, records session `duration_ms`, enforces concurrency/timeout/buffer caps, and provides a simulated shell (`whoami`, `id`, `uname`, `ps`, `ifconfig`, `cat /etc/passwd`, `wget`, `curl`, etc.) without ever calling `os/exec`.
2. **HTTP Honeypot (`HTTP_PORT`, default `:4488` local / `:80` VPS -> container `:8080`)**: Emulates a WordPress site with login/admin panels (`/login`, `/wp-login.php`, `/admin`, `/wp-admin`, `/phpmyadmin`, `/.env`, `/config.php`). Logs 100% of requests asynchronously (including `http_status`) without stalling on backend latency.
3. **Backend & Processing Pipeline (`127.0.0.1:9090`)**:
   - **Ingestion & Normalizer**: Accepts authenticated `POST /api/events` (`X-API-Key`), strips NUL/invalid UTF-8 bytes, bounds lengths, pushes into a buffered Go channel (`1000`), and drains buffered events gracefully on shutdown.
   - **IOC Extractor**: Extracts normalized IP, `user:pass` credentials, malicious payloads (SQLi, XSS, Path Traversal, Command Injection), and scanner User-Agents with UTF-8-safe 500-byte truncation and DB upsert deduplication.
   - **MITRE ATT&CK Mapper**: Evaluates 11 rules across 8 distinct techniques (`T1110.001`, `T1059.004`, `T1087.001`, `T1082`, `T1105`, `T1190`, `T1083`, `T1595.002`) with URL-decode normalization and per-event technique deduplication.
4. **PostgreSQL Database (`honeypot-net` internal only)**: Stores `events`, `iocs`, and `attack_mappings` with no host port published by default.
5. **Dashboard & REST API (`127.0.0.1:9090`)**: Bound to loopback by default (accessed on VPS via SSH tunnel), built with Go `html/template`, XSS-escaped DOM rendering, security headers, and Chart.js 4.x.

---

## 2. Prerequisites

- **Docker** & **Docker Compose v2**
- **Go 1.26+** (for unit/integration tests, automated pentest CLI, and EDA reporting)

---

## 3. Setup and Startup

### Configure environment and launch all 4 containers:

```bash
cp .env.example .env
# Edit .env to set strong DB_PASSWORD, API_KEY, and target SSH_PORT / HTTP_PORT

docker compose up -d --build
docker compose ps
```

Default local access ports:
- **Web Dashboard**: [http://127.0.0.1:9090](http://127.0.0.1:9090)
- **HTTP Honeypot**: [http://localhost:4488](http://localhost:4488)
- **SSH Honeypot**: `localhost:2222`
- **PostgreSQL**: internal Docker network only (`docker exec -it honeypot-postgres psql -U honeypot -d honeypot_db`)

---

## 4. Testing & Automated Pentest

### Unit & Integration Tests (with Race Detector & Coverage):
```bash
go test -race -cover ./...
```

### Automated Pentest CLI (against running Docker Compose stack):
```bash
go run ./scripts/pentest -ssh 127.0.0.1:2222 -http http://127.0.0.1:4488 -backend http://127.0.0.1:9090 -api-key "<API_KEY>"
```

The pentest CLI executes and asserts **PASS/FAIL** for:
- **Functional Suite (6 attack groups):** SSH brute-force (`password`, `keyboard-interactive`, auth-only), SSH post-exploitation (`exec` & interactive shell), HTTP recon (`/.env`, `/phpmyadmin`, `/admin`, scanner UA), HTTP login brute-force, HTTP injection (SQLi, XSS, CmdInj), and HTTP path traversal — verifying DB/API events, all 4 IOC types, and all 8 MITRE ATT&CK techniques.
- **Hardening & Resilience Suite:** `X-API-Key` enforcement (`401`), JSON error escaping (`400`), security headers, oversized + `\x00` payload resilience, SSH connection flood (60 sockets) + recovery, and Slowloris `ReadHeaderTimeout`.

*(Quick curl/ssh smoke script is also available at `bash scripts/test_attacks.sh`.)*

---

## 5. API Endpoints

| Method | Path | Description | Auth / Params | Response Format |
|---|---|---|---|---|
| `GET` | `/` | Dashboard overview UI | Loopback / SSH tunnel | HTML |
| `GET` | `/events` | Events list UI | Loopback / SSH tunnel | HTML |
| `GET` | `/iocs` | Indicators of Compromise (IOC) UI | Loopback / SSH tunnel | HTML |
| `GET` | `/attacks` | MITRE ATT&CK matrix UI | Loopback / SSH tunnel | HTML |
| `POST` | `/api/events` | Push event to pipeline | `X-API-Key` header (when `API_KEY` set) | JSON (`{"id":"...","status":"ok"}`) |
| `GET` | `/api/events` | Query events | `type`, `source_ip`, `from`, `to`, `limit` (1–1000) | JSON array of `Event` |
| `GET` | `/api/iocs` | Query extracted IOCs | `limit` (default 200, max 1000) | JSON array of `IOC` |
| `GET` | `/api/attacks` | Query MITRE ATT&CK mappings | `limit` (default 200, max 1000) | JSON array of `AttackMapping` |
| `GET` | `/api/stats` | Aggregated metrics for charts | — | JSON `Stats` |

---

## 6. MITRE ATT&CK Mapping Matrix (11 Rules)

| # | Service | Tactic | Technique ID | Technique Name | Detection Signal |
|---|---|---|---|---|---|
| 1 | SSH | Credential Access (`TA0006`) | **T1110.001** | Brute Force: Password Guessing | `ssh_user != ""` and `ssh_password != ""` |
| 2 | SSH | Execution (`TA0002`) | **T1059.004** | Unix Shell | Non-empty `ssh_commands` (`shell` or `exec`) |
| 3 | SSH | Discovery (`TA0007`) | **T1087.001** | Account Discovery: Local Account | Commands referencing `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/home/` |
| 4 | SSH | Discovery (`TA0007`) | **T1082** | System Information Discovery | Word-boundary match for `uname`, `whoami`, `id`, `hostname`, `uptime`, `nproc`, `ifconfig`, `ps`, `ip a`, `/etc/os-release` |
| 5 | SSH | Command and Control (`TA0011`) | **T1105** | Ingress Tool Transfer | Word-boundary match for `wget`, `curl`, `tftp`, `scp`, `fetch` |
| 6 | HTTP | Credential Access (`TA0006`) | **T1110.001** | Brute Force: Password Guessing | `POST` to path containing `login` or `wp-login` |
| 7 | HTTP | Initial Access (`TA0001`) | **T1190** | Exploit Public-Facing Application | SQLi syntax (`' OR 1=1`, `UNION SELECT`, `SELECT ... FROM`, `SLEEP(...)`, etc.) in path/body (URL-decoded) |
| 8 | HTTP | Initial Access (`TA0001`) | **T1190** | Exploit Public-Facing Application | XSS patterns (`<script`, `javascript:`, `onerror=`, `document.cookie`) in path/body (URL-decoded) |
| 9 | HTTP | Discovery (`TA0007`) | **T1083** | File and Directory Discovery | Path traversal (`../`, `..\`, `/etc/passwd`, `/etc/shadow`) in path/body (URL-decoded) |
| 10 | HTTP | Execution (`TA0002`) | **T1059.004** | Unix Shell | Command injection (`;`, `\|`, `\|\|`, `&&`, `$(...)`, backticks + Unix command) in path/body |
| 11 | HTTP | Reconnaissance (`TA0043`) | **T1595.002** | Active Scanning: Vulnerability Scanning | Sensitive paths (`/admin`, `/wp-admin`, `/phpmyadmin`, `/.env`, `/config.php`, `/.git`, etc.) or scanner User-Agent (`sqlmap`, `nikto`, `nmap`, `gobuster`, etc.) |

---

## 7. Directory Structure

```
.
├── cmd/
│   ├── backend/             # Backend API & Pipeline service (Dockerfile + main.go)
│   ├── http-honeypot/       # HTTP Honeypot service (Dockerfile + main.go)
│   └── ssh-honeypot/        # SSH Honeypot service (Dockerfile + main.go)
├── internal/
│   ├── analysis/            # patterns.go, ioc_extractor.go, mitre_mapper.go, analysis_test.go
│   ├── api/                 # router.go, event_handler.go, query_handler.go, dashboard_handler.go, api_test.go
│   ├── config/              # Env config loader (config.go)
│   ├── dashboard/templates/ # XSS-hardened HTML templates + Chart.js
│   ├── httppot/             # Async HTTP honeypot, handler.go, server.go, httppot_test.go
│   ├── models/              # Event, IOC, AttackMapping structs
│   ├── pipeline/            # normalizer.go, ingestion.go, storage.go, pipeline_test.go
│   └── sshpot/              # fakeshell.go, handler.go, server.go, sshpot_test.go
├── migrations/
│   └── 001_init.sql         # PostgreSQL schema & indexes
├── scripts/
│   ├── eda/                 # SQL queries (eda_queries.sql) & Markdown EDA report generator (report.go)
│   ├── pentest/             # Automated Go Functional + Hardening pentest CLI (main.go)
│   ├── backup_db.ps1        # Windows PostgreSQL backup script
│   ├── backup_db.sh         # Linux/VPS PostgreSQL backup script
│   ├── generate_ssh_hostkey.go
│   └── test_attacks.sh
├── docs/                    # Architecture, operations, scope/scenarios, testing & EDA docs
├── .dockerignore
├── .env.example
└── docker-compose.yml
```

---

## 8. Security & Hardening Notes

- **Container Hardening**: All Go services run as non-root `appuser` (`UID 10001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, with `mem_limit`, `cpus`, `pids_limit`, and Docker log rotation (`10m x 3`).
- **Network Isolation**: PostgreSQL `5432` is never exposed to the host; Backend `9090` binds `127.0.0.1` by default (accessed via SSH tunnel on VPS) and enforces `X-API-Key` on `POST /api/events`.
- **No Real Command Execution**: SSH shell output is purely simulated (`fakeshell.go`, zero `os/exec`), with host keys stored in a persistent Docker volume (`sshdata`) rather than baked into the image.
- **DoS & Payload Protection**: SSH enforces max 50 concurrent connections, 10s handshake / 30s idle / 2m max session deadlines, and line/command buffer caps; HTTP servers enforce header/read/write/idle timeouts and 10KB body / 64KB header caps; Normalizer strips `\x00` and invalid UTF-8.
