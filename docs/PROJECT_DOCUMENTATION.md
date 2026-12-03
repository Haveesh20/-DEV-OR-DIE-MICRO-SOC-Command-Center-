# SOC Sentinel — Engineering Documentation & Architecture Guide

> **Event:** DEV OR DIE — Track: Web Development  
> **Team:** Estus — Himanshi Gupta (Team Leader, Reg. No. 20253117) & Haveesh Pattapurati (Reg. No. 20253551)  

---

## 1. Executive Summary & Objectives

**SOC Sentinel** is a real-time mini Security Operations Center (SOC) web application designed to simulate, ingest, classify, visualize, and respond to cyber threats end-to-end across three user roles (**Admin**, **Analyst**, and **User / System Owner**).

### Core Objectives
1. **Real-Time Threat Monitoring:** Continuously ingest simulated attack logs (XSS, SQL Injection, Port Scans, Brute-Force / Failed Logins) and stream them live via WebSockets.
2. **Automated Threat Classification:** Evaluate incoming logs through a sliding-window rule engine that escalates suspicious patterns into tracked incidents.
3. **Full Incident Lifecycle Management:** Track incidents across `Open -> In Progress -> Resolved` states with analyst claiming/assignment, audit trails, and resolution notes.
4. **Live Security Intelligence Dashboards:** Display real-time attack trends, severity distributions, active incidents, top attacker IPs, Geo-mapped attack origins, and analyst activity.
5. **Self-Service Registration & 3-Role RBAC (`ADMIN` | `ANALYST` | `USER`):**
   - **Register & Login:** Users can register or sign in as `USER`, `ANALYST`, or `ADMIN` with optional role verification and JWT authentication.
   - **System-Scoped End-User Isolation (`USER`):** Each `USER` has a `system_id` (e.g., `sys-user1`) and can access **only** the logs and incidents captured from their own system along with each log's live investigation condition (`Monitored`, `Open`, `In Progress`, `Resolved`).
6. **User Activity Assistant Chatbot:** Signed-in `USER` accounts get a live SOC chatbot (`POST /api/v1/my/chat`) grounded in their own system's logs, incident statuses, solved percentage, and remediation playbooks.
7. **Advanced Detection & Visualization:** Detect anomalous traffic spikes, render geo-mapped attack origins, and attach **OWASP Top 10** and **MITRE ATT&CK** remediation playbooks.
8. **Resilient Local & Docker Execution:** Full multi-container Docker stack (Postgres, MongoDB, Redis, Celery, Daphne, Vite) plus automatic SQLite (`AttackLogRecord`) and in-memory sliding-window / Channels fallbacks with fast circuit-breakers for zero-Docker local runs.

### Target Operational Metrics
- **MTTD (Mean Time to Detect):** Automated log-to-alert classification within `< 2 seconds` of ingestion.
- **MTTR (Mean Time to Respond):** One-click incident claiming, status transitions, and pre-populated OWASP/MITRE remediation playbooks.

---

## 2. Recommended Concrete Tech Stack

The project abstract allows flexibility across layers. Since the repository is initialized with a Python `.gitignore`, the recommended primary stack below locks in cohesive, well-supported technologies that match every layer of the abstract:

| Layer | Abstract Options | Recommended Selection | Why This Choice |
| :--- | :--- | :--- | :--- |
| **Frontend** | React / Vue | **React 18 + TypeScript + Vite** | Fast HMR, strong typing for incident/log payloads, rich charting (`Recharts` / `ECharts`) and map (`react-simple-maps` or `Leaflet`) ecosystem. Styled with **Tailwind CSS**. |
| **Backend API & WS** | Node.js / Django / Go | **Django 5 + Django REST Framework + Django Channels** *(Alt: FastAPI or Node.js/Express)* | Aligns with repo's Python setup; built-in ORM/migrations for PostgreSQL, mature auth/RBAC, native async WebSockets via Channels + Daphne/Uvicorn. |
| **Primary Relational DB** | PostgreSQL | **PostgreSQL 16** | ACID compliance for users, RBAC roles, detection rules, incidents, assignments, and audit history. |
| **Log Store** | MongoDB | **MongoDB 7** | High-throughput schema-flexible storage for raw & enriched attack logs with TTL and compound indexes. |
| **Cache, Queue & Pub/Sub** | Redis / Kafka | **Redis 7** (+ **Celery** or **Redis Streams**) | Single lightweight service handling (1) dashboard metric caching, (2) sliding-window attack counters, (3) async log worker queue, and (4) Channels WebSocket pub/sub. *(Kafka can be added in Phase 6 if horizontal streaming scale is demonstrated.)* |
| **DevOps & CI/CD** | CI/CD Pipeline | **Docker Compose + GitHub Actions** | One-command local orchestration (`postgres`, `mongo`, `redis`, `backend`, `worker`, `frontend`, `simulator`) and automated lint/test/build checks on PRs. |

---

## 3. System Architecture & Data Flow

SOC Sentinel follows a **three-layer client-server architecture** augmented by an asynchronous ingestion/classification pipeline.

```mermaid
flowchart LR
    SIM["Attack Log Simulator\n(Normal + Burst Modes)"] -->|HTTP POST /api/logs/ingest\nor Redis Stream| INGEST["Backend Ingestion Endpoint\n(Django / DRF)"]
    INGEST -->|Enqueue raw log| QUEUE["Redis Queue / Broker\n(Celery / Streams)"]
    QUEUE -->|Consume async| WORKER["Classification & Anomaly Worker"]

    WORKER -->|1. Enrich GeoIP & Store| MONGO[("MongoDB\nattack_logs")]
    WORKER -->|2. Sliding-window counters\n& Dashboard metric cache| REDIS[("Redis\nCache & Counters")]
    WORKER -->|3. Create / Escalate Incident| PG[("PostgreSQL\nUsers, Rules, Incidents")]
    WORKER -->|4. Publish live events| PUBSUB["Redis Pub/Sub\n(Channels Layer)"]

    PUBSUB -->|WebSocket push:\nlog.new, incident.created,\nmetrics.tick, anomaly.spike| FE["React + TS Frontend\n(SOC Dashboard, User Portal,\nActivity Chatbot, Geo Map)"]
    FE -->|REST APIs:\nAuth/Register, My Logs & Chat,\nIncidents, Rules, Metrics| INGEST
    INGEST --> PG
    INGEST --> MONGO
    INGEST --> REDIS
```

### End-to-End Log-to-Incident Pipeline
1. **Simulation / Ingestion:** The simulator (or `/api/v1/my/simulate`) emits structured attack events (XSS, SQLi, Port Scan, Brute Force) tagged with `system_id` and `owner_username` to `POST /api/v1/logs/ingest`.
2. **Validation & Queuing:** The API validates the payload schema, returns `202 Accepted`, and dispatches to Celery (or executes eagerly via `CELERY_TASK_ALWAYS_EAGER=True` in local `USE_SQLITE` dev).
3. **Owner Attribution, Enrichment & Persistence:**
   - Resolves `owner_user_id`, `owner_username`, and `system_id` from the target user/host.
   - Resolves GeoIP metadata (`country`, `city`, `lat`, `lng`).
   - Saves the enriched log document to MongoDB `attack_logs` (or falls back automatically to PostgreSQL/SQLite `AttackLogRecord` when MongoDB is offline).
4. **Threat Classification & Correlation:**
   - Updates Redis sliding-window counters scoped by `(source_ip, system_id)` (with an in-memory sliding-window fallback when Redis is offline).
   - Evaluates active rules from DB and creates/updates `Incident` rows linked to `affected_user` and `system_id`, backfilling correlated logs in the detection window.
5. **Anomaly Spike Detection:**
   - Compares current 1-minute log rate against a rolling baseline (mean + standard deviation / Z-score) and emits `anomaly.spike` alerts.
6. **Scoped Real-Time Broadcast:**
   - Staff (`ADMIN`, `ANALYST`) receive all events on `soc_events`.
   - End users (`USER`) join a private `soc_user_<user_id>` channel group and receive only events belonging to their own system.

---

## 4. Repository & Project Structure

```text
-DEV-OR-DIE-MICRO-SOC-Command-Center-/
├── .github/
│   └── workflows/
│       └── ci.yml                      # Lint, test, and build checks for backend & frontend
├── docs/
│   └── PROJECT_DOCUMENTATION.md        # Master architecture, API & setup documentation
├── infra/
│   └── docker-compose.yml              # Postgres, MongoDB, Redis, Backend, Worker, Beat, Simulator, Frontend
├── docker-compose.yml                  # Root Compose entrypoint (includes infra/docker-compose.yml)
├── start-docker.ps1                    # Windows PowerShell launcher for the dockerized stack
├── backend/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── pyproject.toml                  # Dependencies (Django, DRF, Channels, Celery, pymongo, redis, pytest, ruff)
│   ├── manage.py
│   ├── config/
│   │   ├── settings/
│   │   │   ├── base.py
│   │   │   ├── dev.py                  # SQLite + eager Celery fallback when POSTGRES_HOST is unset
│   │   │   └── prod.py
│   │   ├── urls.py
│   │   ├── asgi.py                     # HTTP + WebSocket routing (Django Channels / Daphne)
│   │   └── celery.py                   # Async task worker & Beat schedule configuration
│   └── apps/
│       ├── accounts/                   # Auth (Register, JWT Login/Refresh), User model (ADMIN/ANALYST/USER + system_id), RBAC
│       ├── ingestion/                  # Log ingestion, GeoIP, Mongo + AttackLogRecord fallback, user-scoped services & chatbot
│       ├── detection/                  # Rule engine, sliding-window correlation, anomaly spike detector
│       ├── incidents/                  # Incident CRUD, state machine (Open->In Progress->Resolved), affected_user, audit logs
│       ├── remediation/                # OWASP Top 10 & MITRE ATT&CK playbook matcher & suggestions
│       ├── analytics/                  # Dashboard aggregations, Redis caching, SQL fallback trends/IPs/geo
│       └── realtime/                   # Scoped WebSocket consumers (soc_events & soc_user_<id>) & broadcaster
├── simulator/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── requirements.txt
│   ├── main.py                         # Continuous attack generator attributing events to sys-user1 / sys-user2
│   ├── generators/
│   │   ├── xss.py
│   │   ├── sqli.py
│   │   ├── port_scan.py
│   │   └── brute_force.py
│   └── data/
│       └── ip_geo_pool.json
├── frontend/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── index.html
│   └── src/
│       ├── app/
│       │   ├── App.tsx
│       │   ├── authContext.ts
│       │   ├── router.tsx              # Role-guarded routes (Admin, Staff, User)
│       │   └── store.tsx               # AuthProvider (login, register, logout, role helpers)
│       ├── services/
│       │   ├── api.ts                  # Fetch wrapper with JWT refresh, register, user portal & chatbot APIs
│       │   └── websocket.ts            # Reconnecting WebSocket client
│       ├── types/
│       │   └── soc.ts                  # Shared TypeScript interfaces (UserRole, UserAttackLog, ChatbotReply, etc.)
│       ├── components/
│       │   ├── chat/                   # UserChatbotPanel (live system-scoped assistant)
│       │   ├── incidents/              # ResolvedIncidentsView (shared archive + reopen tracking table)
│       │   ├── layout/                 # AppShell (role-aware sidebar), RoleBadge
│       │   ├── charts/                 # AttackTrendsChart, SeverityDonut
│       │   ├── map/                    # GeoAttackMap
│       │   └── common/                 # SeverityBadge, StatusPill
│       └── pages/
│           ├── LoginPage.tsx           # Dual Sign In + Register with role cards & demo credentials
│           ├── DashboardPage.tsx       # Staff SOC overview, KPIs, charts, Geo map
│           ├── LiveLogsPage.tsx        # Staff streaming log tail (shows source IP & system_id)
│           ├── IncidentsPage.tsx       # Staff active incident queue & claim controls
│           ├── ResolvedIncidentsPage.tsx # Staff archive of resolved incidents & reopen tracking
│           ├── IncidentDetailPage.tsx  # Staff triage, remediation playbook, reopen & audit trail
│           ├── UserActivityPage.tsx    # (User) Own-system logs, log condition pills, solved progress & embedded chatbot
│           ├── UserResolvedIncidentsPage.tsx # (User) Own-system resolved incidents archive & reopen tracking
│           ├── UserChatbotPage.tsx     # (User) Full-page Activity Chatbot view
│           ├── RulesAdminPage.tsx      # (Admin only) Threshold rules & simulator controls
│           ├── UsersAdminPage.tsx      # (Admin only) Manage Admin/Analyst/User accounts & system_id
│           └── UnauthorizedPage.tsx
├── .env.example                        # Template environment variables (never commit .env)
├── .gitignore
└── README.md
```

---

## 5. Data Models & Storage Architecture

### 5.1 PostgreSQL Schema (Structured & Relational Data)

1. **`users`**
   - `id` (UUID, PK), `username` (unique), `email` (unique), `password_hash`, `role` (`ADMIN` | `ANALYST` | `USER`), `system_id` (indexed string, auto-populated as `sys-<username>` for `USER`), `is_active`, `created_at`
2. **`detection_rules`**
   - `id` (UUID, PK), `name`, `attack_type` (`XSS` | `SQLI` | `PORT_SCAN` | `BRUTE_FORCE` | `ANY`), `threshold_count` (int), `window_seconds` (int), `severity` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`), `is_enabled` (bool), `cooldown_seconds` (int), `created_by` (FK -> `users.id`), `updated_at`
3. **`incidents`**
   - `id` (UUID, PK), `title`, `description`, `attack_type`, `severity`, `status` (`OPEN` | `IN_PROGRESS` | `RESOLVED`), `source_ip` (INET/varchar), `system_id` (indexed string), `affected_user` (FK -> `users.id`, nullable), `rule_id` (FK -> `detection_rules.id`, nullable), `assigned_to` (FK -> `users.id`, nullable), `resolved_by` (FK -> `users.id`, nullable), `reopened_by` (FK -> `users.id`, nullable), `event_count` (int), `reopen_count` (int), `resolved_count` (int), `sample_log_ids` (JSON array), `remediation_id` (FK -> `remediation_playbooks.id`), `detected_at`, `acknowledged_at`, `resolved_at`, `last_reopened_at`, `resolution_notes`
4. **`incident_audit_logs`**
   - `id` (UUID, PK), `incident_id` (FK -> `incidents.id`), `actor_id` (FK -> `users.id`, nullable for system), `action` (`CREATED` | `ASSIGNED` | `STATUS_CHANGED` | `REOPENED` | `COMMENT_ADDED` | `ESCALATED`), `details` (JSON), `created_at`
5. **`remediation_playbooks`**
   - `id` (UUID, PK), `attack_type`, `owasp_category`, `mitre_technique`, `summary`, `immediate_steps` (JSON list), `long_term_fixes` (JSON list)
6. **`attack_log_records`** *(SQL Fallback Table)*
   - `id` (UUID, PK), `event_id`, `timestamp`, `source_ip`, `target_endpoint`, `target_port`, `attack_type`, `severity`, `payload_snippet`, `http_method`, `status_code`, `geo` (JSON), `system_id`, `owner_username`, `owner_user` (FK -> `users.id`), `classified`, `incident_id`

### 5.2 MongoDB Collection (High-Volume Logs)

**Collection:** `attack_logs`
```json
{
  "_id": "ObjectId(...)",
  "event_id": "uuid-v4",
  "timestamp": "2026-12-02T13:15:42.120Z",
  "source_ip": "185.220.101.45",
  "target_endpoint": "/api/v1/login",
  "target_port": 443,
  "attack_type": "BRUTE_FORCE",
  "severity": "MEDIUM",
  "payload_snippet": "Failed login attempt for user 'user1'",
  "http_method": "POST",
  "status_code": 401,
  "geo": {
    "country": "Germany",
    "country_code": "DE",
    "city": "Frankfurt",
    "lat": 50.1109,
    "lng": 8.6821
  },
  "system_id": "sys-user1",
  "owner_username": "user1",
  "owner_user_id": "uuid-of-owner-or-null",
  "classified": true,
  "incident_id": "uuid-of-incident-or-null"
}
```
**MongoDB Indexes:**
- `{ timestamp: -1 }`
- `{ attack_type: 1, timestamp: -1 }`
- `{ source_ip: 1, timestamp: -1 }`
- `{ incident_id: 1 }`
- `{ system_id: 1, timestamp: -1 }`
- `{ owner_user_id: 1, timestamp: -1 }`
- `{ owner_username: 1, timestamp: -1 }`

### 5.3 Redis Key Design (Cache, Sliding Windows, Pub/Sub)

| Purpose | Key Pattern | Data Structure / TTL |
| :--- | :--- | :--- |
| Sliding window for rule detection | `win:{attack_type}:{source_ip}` | Sorted Set (`ZSET`) of timestamps; `ZREMRANGEBYSCORE` trims older than `window_seconds`. |
| Port scan unique ports | `ports:{source_ip}` | `HASH` or `ZSET` mapping port -> timestamp with TTL = `window_seconds`. |
| Incident deduplication cooldown | `cooldown:{rule_id}:{source_ip}` | String (`incident_id`) with TTL = `cooldown_seconds`. |
| Per-minute event counts (anomaly) | `rate:minute:{YYYYMMDDHHMM}` | Integer counter (`INCR`, TTL = 2 hours). |
| Cached dashboard KPIs | `cache:dashboard:summary` | JSON string with short TTL (5s) or invalidated on incident/log updates. |
| WebSocket broadcast channel | `soc:events` | Redis Pub/Sub via Django Channels channel layer. |

---

## 6. Core Engine Logic & Feature Specifications

### 6.1 Role-Based Access Control (RBAC)

| Capability | User (`USER`) | Analyst (`ANALYST`) | Admin (`ADMIN`) |
| :--- | :---: | :---: | :---: |
| Self-Service Registration & Login | Yes | Yes | Yes |
| View Own System's Logs & Condition (`/my-activity`) | Yes (own `system_id` only) | Yes | Yes |
| View Own System's Resolved Archive (`/my-resolved`) | Yes (own `system_id` only) | Yes | Yes |
| Activity Assistant Chatbot (`/my-chat`) | Yes (own system only) | Yes | Yes |
| Trigger Sample Telemetry for Own System | Yes | Yes | Yes |
| View Global Live Dashboard, Geo Map & All-System Logs | No (`403`) | Yes | Yes |
| View All Incidents & Linked Evidence | No (`403`) | Yes | Yes |
| Claim / Self-Assign Open Incidents | No (`403`) | Yes | Yes |
| Transition Incident (`Open -> In Progress -> Resolved`) & Notes | No (`403`) | Yes (own/unassigned) | Yes (any incident) |
| Reassign Incidents to Other Analysts | No | No | Yes |
| Create / Edit / Enable / Disable Detection Rules | No | No | Yes |
| Control Attack Simulator (Start/Stop/Trigger Spike) | No | No | Yes |
| Manage Users, Roles & System IDs | No | No | Yes |

### 6.2 Rule-Based Threat Classification Engine

Default seeded rules to ship out of the box:
1. **Brute-Force Escalation:** `>= 5` `BRUTE_FORCE` / failed login events from the same `source_ip` within `60s` -> Create `HIGH` incident (`MITRE T1110`).
2. **SQL Injection Burst:** `>= 2` `SQLI` events from the same `source_ip` within `120s` (or single `CRITICAL` signature) -> Create `CRITICAL` incident (`OWASP A03:2021`, `MITRE T1190`).
3. **XSS Probe Pattern:** `>= 3` `XSS` payloads from the same `source_ip` within `120s` -> Create `HIGH` incident (`OWASP A03:2021`).
4. **Port Scan Sweep:** `>= 10` distinct `target_port` probes from the same `source_ip` within `30s` -> Create `MEDIUM` (or `HIGH` if `>= 25` ports) incident (`MITRE T1046`).

**Deduplication Rule:** If `cooldown:{rule_id}:{source_ip}` exists in Redis, append the log ID to the existing open/in-progress incident and increment `event_count` instead of creating duplicate incident noise.

### 6.3 Anomaly Spike Detection
- Maintain the last 30 one-minute buckets of total log volume in Redis (`rate:minute:*`).
- Every 10–15 seconds (via Celery beat or background scheduler), compute rolling mean $\mu$ and standard deviation $\sigma$ over the prior baseline minutes.
- Trigger an **Anomaly Spike Alert** when:
  - Current 1-minute rate $x > \max(\text{MIN\_FLOOR},\ \mu + 2.5 \cdot \sigma)$ (e.g., `MIN_FLOOR = 30 events/min` so quiet startup periods don't false-trigger).
- Broadcast `anomaly.spike` over WebSocket to display a live banner on the dashboard and optionally auto-create an `ANOMALY_SPIKE` incident.

### 6.4 Automated Remediation Suggestions
Each incident links to a deterministic remediation playbook based on `attack_type`:
- **XSS:** Encode output contextually, enforce strict Content-Security-Policy (`CSP`), sanitize rich HTML inputs, set `HttpOnly`/`SameSite` cookie flags.
- **SQLi:** Replace string-concatenated queries with parameterized queries / ORM bindings, apply least-privilege DB roles, enable WAF SQLi ruleset.
- **Brute Force:** Rate-limit login endpoint per IP & username, enforce exponential backoff / account lockout, require MFA, block offending IP at edge firewall.
- **Port Scan:** Block scanning IP at firewall/security group, close unused ports, restrict management ports to VPN/bastion allowlists.

---

## 7. API & WebSocket Contract

### 7.1 REST Endpoints (`/api/v1`)
- **Auth:**
  - `POST /auth/register` — Self-service registration for `ADMIN`, `ANALYST`, or `USER` (auto-assigns `system_id` for `USER`), returns JWT pair + profile.
  - `POST /auth/login` — Accepts username/email, password, and optional `role` check; returns access/refresh JWT + user profile.
  - `POST /auth/refresh` — Refreshes access token.
  - `GET /auth/me` — Current authenticated profile.
- **User System Portal & Chatbot (Authenticated):**
  - `GET /my/logs` — Paginated logs strictly belonging to the signed-in user's system, enriched with live `condition` (`MONITORED`, `OPEN`, `IN_PROGRESS`, `RESOLVED`), assigned analyst, and resolution notes.
  - `GET /my/summary` — User's personal log counts, condition breakdown, incident resolution progress (`solved_percentage`), and latest incidents.
  - `GET /my/resolved-incidents` — User-scoped resolved incidents archive (`severity`, `attack_type`, `reopened_only` filters) with `reopen_count`, `resolved_count`, resolution notes, timings, and audit timeline.
  - `POST /my/chat` — Activity Assistant chatbot answering questions about current activity condition, solved percentage, reopen counts, recent logs, assigned analysts, and remediation steps.
  - `POST /my/simulate` — Generates a sample telemetry batch for the authenticated user's own `system_id`.
- **Logs & Ingestion (Staff / Simulator):**
  - `POST /logs/ingest` — Accepts single or batch simulated logs (authenticated via `X-Simulator-Key` or Admin JWT).
  - `GET /logs` — Paginated global log query (`IsAnalystOrAdmin`) with filters (`attack_type`, `severity`, `source_ip`, `from`, `to`, `q`).
- **Incidents (`IsAnalystOrAdmin`):**
  - `GET /incidents` — List/filter incidents (`status`, `exclude_status`, `severity`, `assigned_to`, `attack_type`, `reopened_only`), returning `reopen_count`, `resolved_count`, `resolved_by_username`, `reopened_by_username`, `last_reopened_at`, `time_to_detect_seconds`, `time_to_resolve_seconds`, and `audit_logs`.
  - `GET /incidents/{id}` — Incident detail + correlated logs + audit history + remediation playbook.
  - `PATCH /incidents/{id}` — Update status (`OPEN` <-> `IN_PROGRESS` <-> `RESOLVED`, tracking `reopen_count`/`resolved_count` & `REOPENED` audit logs), assignee, or resolution notes.
- **Analytics (`IsAnalystOrAdmin`):**
  - `GET /analytics/summary` — Active incidents, logs/min, MTTD, MTTR, severity breakdown.
  - `GET /analytics/trends?range=1h|24h` — Time-bucketed attack counts by type.
  - `GET /analytics/top-ips` — Top attacker IPs with counts & GeoIP.
  - `GET /analytics/geo` — Country/coordinate aggregation for the Geo Attack Map.
  - `GET /analytics/analysts` — Incidents claimed/resolved and average MTTR per analyst.
- **Admin Only (`IsAdmin`):**
  - `GET/POST/PATCH/DELETE /admin/rules` — Manage threat classification rules.
  - `GET/POST/PATCH /admin/users` — Manage Admin/Analyst/User accounts, roles, and `system_id`.
  - `POST /admin/simulator/mode` — Toggle simulator intensity (`idle` | `normal` | `spike` | `custom_attack`) and trigger bursts.

### 7.2 WebSocket Endpoint (`/ws/soc/`)
Authenticated via JWT query param or first-frame auth message.
- **Staff (`ADMIN` / `ANALYST`)** join `soc_events` and receive all `log.new`, `incident.created`, `incident.updated`, `metrics.tick`, and `anomaly.spike` events.
- **End Users (`USER`)** join only `soc_user_<user_id>` and receive real-time `log.new` and `incident.*` updates scoped exclusively to their own system.

---

## 8. Running, Seeding & Verification

### 8.1 Docker Compose (Full Stack)
```powershell
Copy-Item .env.example .env
.\start-docker.ps1
# or: docker compose up --build
```
Runs PostgreSQL 16, MongoDB 7, Redis 7, Django/Daphne (`8000`), Celery Worker & Beat, Attack Simulator, and Vite Frontend (`5173`).

### 8.2 Local Windows Development (SQLite + In-Memory Channels)
```powershell
# Terminal 1 — Backend
cd backend
$env:USE_SQLITE="True"; $env:CHANNEL_BACKEND="memory"
.venv\Scripts\python.exe manage.py migrate
.venv\Scripts\python.exe manage.py seed_soc
.venv\Scripts\daphne.exe -b 127.0.0.1 -p 8000 config.asgi:application

# Terminal 2 — Frontend
cd frontend
npm run dev

# Terminal 3 — Attack Simulator
cd simulator
$env:BACKEND_URL="http://127.0.0.1:8000"
python main.py
```

### 8.3 Demo Credentials (`seed_soc`)

| Role | Username | Password | System ID | Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `Admin@12345` | — | Full access, Rule CRUD, Simulator bursts, User/RBAC management |
| **Analyst** | `analyst1` | `Analyst@12345` | — | Live Dashboard, Live Logs, Claim & Resolve Incidents |
| **Analyst** | `analyst2` | `Analyst@12345` | — | Live Dashboard, Live Logs, Claim & Resolve Incidents |
| **User** | `user1` | `User@12345` | `sys-user1` | Own system's logs & conditions (`/my-activity`) + Activity Chatbot |
| **User** | `user2` | `User@12345` | `sys-user2` | Own system's logs & conditions (`/my-activity`) + Activity Chatbot |

### 8.4 Automated Checks
- **Backend (`pytest`):** `USE_SQLITE=True CHANNEL_BACKEND=memory pytest -v` (15 test cases covering auth/register, 3-role RBAC isolation, user-scoped logs/conditions, chatbot replies, sliding-window detection, anomaly spikes, incident lifecycle, and multi-reopen resolved archive tracking).
- **Frontend (`eslint` + `tsc` + `vite build`):** `npm run lint && npm run build`.

---

## 9. Live Demo Walkthrough (5-Minute Script)

1. **Register & Login (30s):** Demonstrate **Register** (creating a `User`, `Analyst`, or `Admin` account) and **Sign In** with role verification.
2. **User Portal & Activity Chatbot (60s):** Sign in as **`user1`** (`User@12345`), inspect logs strictly from `sys-user1` with their live conditions (`Monitored`, `Flagged (Open)`, `Under Investigation`, `Solved / Resolved`), and ask the **Activity Assistant** *"What is the condition of my activity right now?"* and *"How much has been solved?"*.
3. **Live SOC Dashboard & Geo Map (60s):** Sign in as **`analyst1`** or **`admin`** to view global attack trends, severity split, top attacker IPs, and Geo Map markers.
4. **Trigger Attack Burst & Anomaly Spike (60s):** From Admin Simulator Controls, click **Trigger Attack Burst** and watch live logs, spike alerts, and `HIGH`/`CRITICAL` incidents escalate.
5. **Claim, Remediate & Verify Solved Progress (60s):** Claim an incident affecting `sys-user1` (`Open -> In Progress`), review the **OWASP / MITRE ATT&CK** playbook, add resolution notes, mark **Resolved**, and switch back to `user1` to see **Solved Progress** and the chatbot reflect the resolution immediately.
