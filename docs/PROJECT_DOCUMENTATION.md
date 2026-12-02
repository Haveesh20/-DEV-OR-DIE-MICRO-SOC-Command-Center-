# SOC Sentinel — Engineering Blueprint & Implementation Guide

> **Event:** DEV OR DIE — Track: Web Development  
> **Team:** Estus — Himanshi Gupta (Team Leader, Reg. No. 20253117) & Haveesh Pattapurati (Reg. No. 20253551)  
> **Source Specification:** `SOC Sentinel Project Abstract.pdf` (DEV OR DIE Project Abstract)

---

## 1. Executive Summary & Objectives

**SOC Sentinel** is a real-time mini Security Operations Center (SOC) web application designed to simulate, detect, classify, visualize, and respond to cyber threats end-to-end.

### Core Objectives
1. **Real-Time Threat Monitoring:** Continuously ingest simulated attack logs (XSS, SQL Injection, Port Scans, Brute-Force / Failed Logins) and stream them live to analysts.
2. **Automated Threat Classification:** Evaluate incoming logs through a rule-driven correlation engine that escalates suspicious patterns into tracked incidents.
3. **Full Incident Lifecycle Management:** Track incidents across `Open -> In Progress -> Resolved` states with analyst assignment, audit trails, and resolution notes.
4. **Live Security Intelligence Dashboards:** Display real-time attack trends, severity distributions, active incidents, top attacker IPs, and analyst activity.
5. **Advanced Detection & Visualization:** Detect anomalous traffic spikes, render geo-mapped attack origins, and generate actionable remediation suggestions mapped to **OWASP Top 10** and **MITRE ATT&CK**.
6. **Role-Based Access Control (RBAC):** Separate **Admin** and **Analyst** permissions cleanly across UI and API layers.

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

    PUBSUB -->|WebSocket push:\nlog.new, incident.created,\nalert.spike| FE["React + TS Frontend\n(Dashboards, Live Stream,\nIncident Board, Geo Map)"]
    FE -->|REST APIs:\nAuth, Incidents, Rules,\nMetrics| INGEST
    INGEST --> PG
    INGEST --> MONGO
    INGEST --> REDIS
```

### End-to-End Log-to-Incident Pipeline
1. **Simulation / Ingestion:** The simulator emits structured attack events (XSS, SQLi, Port Scan, Failed Login) to `POST /api/logs/ingest` (or directly into a Redis stream/queue).
2. **Validation & Queuing:** The API validates the payload schema, stamps server-received timestamp, returns `202 Accepted` immediately, and pushes the event onto the async queue.
3. **Enrichment & Persistence (Worker):**
   - Resolves simulated/real IP to GeoIP metadata (`country`, `city`, `lat`, `lng`).
   - Saves the enriched log document to MongoDB (`attack_logs`).
4. **Threat Classification & Correlation (Worker):**
   - Updates Redis sliding-window counters (e.g., `failed_login:<ip>` in last 60s, `port_scan:<ip>` distinct ports in last 30s).
   - Evaluates active rules from PostgreSQL (cached in Redis).
   - If a rule triggers (and no active open/in-progress duplicate incident exists within cooldown), creates an **Incident** in PostgreSQL with an attached **Remediation Suggestion**.
5. **Anomaly Spike Detection (Worker / Periodic Task):**
   - Compares current 1-minute log rate against a rolling baseline (mean + standard deviation / Z-score). Emits a high-priority spike alert if threshold is exceeded.
6. **Real-Time Broadcast:** Worker publishes `log.new`, `incident.created`, `metrics.updated`, and `anomaly.spike` events over WebSockets to connected analyst dashboards.

---

## 4. Recommended Project Structure

Organize the repository as a clean, modular monorepo so frontend, backend, async workers, log simulator, and infrastructure stay decoupled yet versioned together:

```text
-DEV-OR-DIE-MICRO-SOC-Command-Center-/
├── .github/
│   └── workflows/
│       └── ci.yml                      # Lint, test, and build checks for backend & frontend
├── docs/
│   └── PROJECT_DOCUMENTATION.md        # This master architecture & implementation guide
├── infra/
│   ├── docker-compose.yml              # Postgres, MongoDB, Redis, Backend, Worker, Frontend, Simulator
│   ├── docker-compose.prod.yml         # Production-like overrides (Nginx, Daphne/Gunicorn)
│   └── nginx/
│       └── default.conf                # Reverse proxy for /api, /ws, and static frontend
├── backend/
│   ├── Dockerfile
│   ├── pyproject.toml                  # Dependencies (Django, DRF, Channels, Celery, pymongo, redis, pytest)
│   ├── manage.py
│   ├── config/
│   │   ├── settings/
│   │   │   ├── base.py
│   │   │   ├── dev.py
│   │   │   └── prod.py
│   │   ├── urls.py
│   │   ├── asgi.py                     # HTTP + WebSocket routing (Django Channels)
│   │   └── celery.py                   # Async task worker configuration
│   └── apps/
│       ├── accounts/                   # Auth (JWT), User model, Admin/Analyst RBAC permissions
│       ├── ingestion/                  # Log ingestion API, payload validation, GeoIP enrichment, Mongo client
│       ├── detection/                  # Rule engine, sliding-window correlation, anomaly spike detector
│       ├── incidents/                  # Incident CRUD, state machine (Open->In Progress->Resolved), audit logs
│       ├── remediation/                # OWASP Top 10 & MITRE ATT&CK playbook matcher & suggestions
│       ├── analytics/                  # Dashboard aggregations, Redis caching, top IPs, trends
│       └── realtime/                   # WebSocket consumers & event broadcaster
├── simulator/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── main.py                         # CLI/service entrypoint with steady & burst attack profiles
│   ├── generators/
│   │   ├── xss.py                      # Realistic XSS payload log generator
│   │   ├── sqli.py                     # SQL Injection payload log generator
│   │   ├── port_scan.py                # Sequential/random port probe generator
│   │   └── brute_force.py              # Repeated failed login bursts from attacker IPs
│   └── data/
│       └── ip_geo_pool.json            # Curated pool of attacker IPs with geo coordinates for demo map
├── frontend/
│   ├── Dockerfile
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── index.html
│   └── src/
│       ├── app/
│       │   ├── App.tsx
│       │   ├── router.tsx              # Protected routes + role guards (Admin vs Analyst)
│       │   └── store.ts                # Auth & live SOC state (Zustand or React Context)
│       ├── services/
│       │   ├── api.ts                  # Axios/fetch wrapper with JWT refresh & error handling
│       │   └── websocket.ts            # Reconnecting WebSocket client & event dispatcher
│       ├── types/
│       │   └── soc.ts                  # Shared TypeScript interfaces (Log, Incident, Rule, Metric)
│       ├── components/
│       │   ├── layout/                 # Sidebar, Topbar, RoleBadge, LiveStatusIndicator
│       │   ├── charts/                 # AttackTrendsChart, SeverityDonut, TopAttackersBar
│       │   ├── map/                    # GeoAttackMap component
│       │   └── common/                 # SeverityBadge, StatusPill, DataTable, Modal
│       └── pages/
│           ├── LoginPage.tsx
│           ├── DashboardPage.tsx       # Executive/SOC overview + live KPIs + charts + Geo map
│           ├── LiveLogsPage.tsx        # Streaming log tail with search/severity/type filters
│           ├── IncidentsPage.tsx       # Incident queue, filter by status/assignee, quick claim
│           ├── IncidentDetailPage.tsx  # Timeline, linked logs, status transition, remediation guide
│           ├── RulesAdminPage.tsx      # (Admin only) Threshold rules & simulator controls
│           └── UsersAdminPage.tsx      # (Admin only) Manage analyst accounts & roles
├── .env.example                        # Template environment variables (never commit .env)
├── .gitignore
└── README.md
```

---

## 5. Data Models & Storage Architecture

### 5.1 PostgreSQL Schema (Structured & Relational Data)

1. **`users`**
   - `id` (UUID, PK), `username` (unique), `email` (unique), `password_hash`, `role` (`ADMIN` | `ANALYST`), `is_active`, `created_at`
2. **`detection_rules`**
   - `id` (UUID, PK), `name`, `attack_type` (`XSS` | `SQLI` | `PORT_SCAN` | `BRUTE_FORCE` | `ANY`), `threshold_count` (int), `window_seconds` (int), `severity` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`), `is_enabled` (bool), `cooldown_seconds` (int), `created_by` (FK -> `users.id`), `updated_at`
3. **`incidents`**
   - `id` (UUID, PK), `title`, `description`, `attack_type`, `severity`, `status` (`OPEN` | `IN_PROGRESS` | `RESOLVED`), `source_ip` (INET/varchar), `rule_id` (FK -> `detection_rules.id`, nullable for anomaly spikes), `assigned_to` (FK -> `users.id`, nullable), `event_count` (int, increments on correlated logs), `sample_log_ids` (JSONB array of Mongo `_id` strings), `remediation_id` (FK -> `remediation_playbooks.id`), `detected_at`, `acknowledged_at`, `resolved_at`, `resolution_notes`
4. **`incident_audit_logs`**
   - `id` (UUID, PK), `incident_id` (FK -> `incidents.id`), `actor_id` (FK -> `users.id`, nullable for system), `action` (`CREATED` | `ASSIGNED` | `STATUS_CHANGED` | `COMMENT_ADDED` | `ESCALATED`), `details` (JSONB), `created_at`
5. **`remediation_playbooks`**
   - `id` (UUID, PK), `attack_type`, `owasp_category` (e.g., `A03:2021-Injection`), `mitre_technique` (e.g., `T1110 - Brute Force`), `summary`, `immediate_steps` (JSONB list), `long_term_fixes` (JSONB list)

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
  "payload_snippet": "Failed login attempt for user 'admin'",
  "http_method": "POST",
  "status_code": 401,
  "geo": {
    "country": "Germany",
    "country_code": "DE",
    "city": "Frankfurt",
    "lat": 50.1109,
    "lng": 8.6821
  },
  "classified": true,
  "incident_id": "uuid-of-incident-or-null"
}
```
**Recommended MongoDB Indexes:**
- `{ timestamp: -1 }` (descending time-series queries & live tail)
- `{ attack_type: 1, timestamp: -1 }` (filtered trend charts)
- `{ source_ip: 1, timestamp: -1 }` (top attacker IPs & incident drill-down)
- Optional TTL index on `timestamp` (e.g., expire logs older than 7 or 30 days in demo environments).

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

| Capability | Analyst | Admin |
| :--- | :---: | :---: |
| View Live Dashboard, Geo Map & Live Log Stream | Yes | Yes |
| View Incidents & Linked Logs | Yes | Yes |
| Claim / Self-Assign Open Incidents | Yes | Yes |
| Transition Incident (`Open -> In Progress -> Resolved`) & Add Notes | Yes (assigned or team policy) | Yes (any incident) |
| Reassign Incidents to Other Analysts | No | Yes |
| Create / Edit / Enable / Disable Detection Rules | No | Yes |
| Control Attack Simulator (Start/Stop/Trigger Spike) | No | Yes |
| Manage Users & Roles | No | Yes |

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
  - `POST /auth/login` — Returns access/refresh JWT + user role.
  - `POST /auth/refresh` — Refreshes access token.
  - `GET /auth/me` — Current authenticated profile.
- **Logs & Ingestion:**
  - `POST /logs/ingest` — Accepts single or batch simulated logs (authenticated via simulator API key).
  - `GET /logs` — Paginated query with filters (`attack_type`, `severity`, `source_ip`, `from`, `to`, `q`).
- **Incidents:**
  - `GET /incidents` — List/filter incidents (`status`, `severity`, `assigned_to`, `attack_type`).
  - `GET /incidents/{id}` — Incident detail + correlated logs + audit history + remediation playbook.
  - `PATCH /incidents/{id}` — Update status (`OPEN` -> `IN_PROGRESS` -> `RESOLVED`), assignee, or resolution notes (enforces valid transitions & RBAC).
- **Analytics:**
  - `GET /analytics/summary` — Active incidents, logs/min, MTTD, MTTR, severity breakdown.
  - `GET /analytics/trends?range=1h|24h` — Time-bucketed attack counts by type.
  - `GET /analytics/top-ips` — Top attacker IPs with counts & GeoIP.
  - `GET /analytics/geo` — Country/coordinate aggregation for the Geo Attack Map.
  - `GET /analytics/analysts` — Incidents claimed/resolved and average MTTR per analyst.
- **Admin Only:**
  - `GET/POST/PATCH/DELETE /admin/rules` — Manage threat classification rules.
  - `GET/POST/PATCH /admin/users` — Manage Admin/Analyst users.
  - `POST /admin/simulator/mode` — Toggle simulator intensity (`idle` | `normal` | `spike` | `custom_attack`).

### 7.2 WebSocket Endpoint (`/ws/soc/`)
Authenticated via JWT query param or first-frame auth message. Server pushes JSON envelopes:
- `log.new` — Newly enriched attack log for the Live Log Stream.
- `incident.created` / `incident.updated` — Real-time incident queue updates.
- `metrics.tick` — Periodic (e.g., every 2s) summary KPI snapshot.
- `anomaly.spike` — Alert banner payload `{ current_rate, baseline_mean, z_score, timestamp }`.

---

## 8. Phased Implementation Plan & Team Work Split

The build is divided into **7 structured phases** (Phase 0 to Phase 6) designed so **Team Leader (Himanshi)** and **Team Member (Haveesh)** can parallelize backend/pipeline work with frontend/UI work cleanly.

> **Suggested Ownership Convention:**
> - **Owner A (Backend, Detection Engine & Infra Lead)** — Focuses on API, databases, rule engine, worker pipeline, WebSocket broadcaster, CI/CD.
> - **Owner B (Frontend, Visualization & Simulator Lead)** — Focuses on React/TS UI, live dashboards, Geo map, incident workflow UX, and Attack Log Simulator.
> *(Both members review each other's PRs and integrate end-to-end at the end of each phase.)*

### Phase 0: Repository Setup & Environment Foundation
- **Goals:** Agree on API contracts, spin up local infrastructure, and bootstrap empty backend/frontend apps.
- **Tasks:**
  1. Finalize `.env.example` and `infra/docker-compose.yml` (PostgreSQL, MongoDB, Redis).
  2. Bootstrap Django project (`config/`, `apps/`, DRF, Channels, Celery) in `backend/`.
  3. Bootstrap React + TypeScript + Vite + Tailwind CSS in `frontend/`.
  4. Configure shared linting/formatting (`ruff` for Python, `eslint` + `prettier` for TypeScript).
- **Done Criteria:** Running `docker compose up` starts Postgres, Mongo, Redis, Backend health check (`/api/v1/health`), and Frontend dev server without errors.

### Phase 1: Authentication, RBAC & Core Data Models
- **Goals:** Secure login, role enforcement (`ADMIN` vs `ANALYST`), and base PostgreSQL/MongoDB schemas.
- **Tasks:**
  - *Backend:* Implement `accounts` app (JWT login/refresh, custom `User` with `role`, DRF permission classes `IsAdmin`, `IsAnalystOrAdmin`). Create migrations for `users`, `detection_rules`, `incidents`, `incident_audit_logs`, `remediation_playbooks`. Seed default Admin, 2 Analysts, and remediation playbooks.
  - *Frontend:* Build `LoginPage`, auth state store, protected routes, role-based navigation sidebar, and API client with automatic token attachment.
- **Done Criteria:** Admin and Analyst users can log in; Admin-only endpoints return `403 Forbidden` for Analysts; seeded playbooks exist in PostgreSQL.

### Phase 2: Attack Log Simulator & Asynchronous Ingestion Pipeline
- **Goals:** Continuous realistic attack generation and non-blocking log storage in MongoDB.
- **Tasks:**
  - *Simulator:* Build `simulator/` generators for `XSS`, `SQLI`, `PORT_SCAN`, and `BRUTE_FORCE` using `ip_geo_pool.json` and configurable emission modes (`normal`, `spike`).
  - *Backend:* Build `POST /api/v1/logs/ingest` -> Celery/Redis queue -> worker that enriches GeoIP, writes to MongoDB `attack_logs`, and exposes `GET /api/v1/logs` with filters/pagination.
  - *Frontend:* Build `LiveLogsPage` with filter controls (severity, attack type, IP search) backed by REST pagination.
- **Done Criteria:** Simulator generates steady attack traffic; logs appear in MongoDB within `< 1s` and render cleanly in the UI table.

### Phase 3: Threat Classification Engine & Incident Management Lifecycle
- **Goals:** Turn raw attack logs into actionable incidents and manage their full lifecycle.
- **Tasks:**
  - *Backend:* Implement Redis sliding-window counters and rule evaluation inside `detection/`; implement incident creation + deduplication cooldown + `event_count` bumping; build `incidents/` REST API (`GET`, `PATCH` status transitions `Open -> In Progress -> Resolved`, assignment, resolution notes, audit trail).
  - *Frontend:* Build `IncidentsPage` (status tabs, severity badges, quick "Claim" button) and `IncidentDetailPage` (correlated log evidence, state transition controls, audit timeline, and **Automated Remediation Suggestions** panel).
- **Done Criteria:** Running a brute-force burst automatically creates a single deduplicated `HIGH` incident; an Analyst can claim it (`In Progress`), view OWASP/MITRE remediation steps, and resolve it (`Resolved`) with notes.

### Phase 4: Real-Time WebSockets & Live SOC Dashboards
- **Goals:** Replace polling with live streaming and deliver rich security intelligence charts.
- **Tasks:**
  - *Backend:* Configure Django Channels + Redis channel layer (`/ws/soc/`); emit `log.new`, `incident.created`, `incident.updated`, and `metrics.tick`; build `analytics/` endpoints with Redis caching (attack trends, severity donut, top attacker IPs, MTTD/MTTR, analyst activity).
  - *Frontend:* Connect `websocket.ts` client with auto-reconnect; upgrade `LiveLogsPage` to stream live incoming logs; build `DashboardPage` with KPI cards (Active Incidents, Events/min, MTTD, MTTR), Attack Trends line/area chart, Severity Distribution chart, Top Attacker IPs table, and Analyst Activity widget.
- **Done Criteria:** Dashboard charts, KPIs, and live log tail update in real time without page refresh as the simulator runs.

### Phase 5: Advanced Detection — Anomaly Spikes, Geo Map & Admin Console
- **Goals:** Complete the differentiator features highlighted in the abstract.
- **Tasks:**
  - *Backend:* Implement rolling baseline Z-score/EWMA anomaly detector (`rate:minute:*`) emitting `anomaly.spike` alerts; implement `GET /api/v1/analytics/geo`; add Admin APIs for rule CRUD (`/admin/rules`), user management (`/admin/users`), and simulator mode control (`/admin/simulator/mode`).
  - *Frontend:* Build `GeoAttackMap` (plotting source attack origins & intensity); add real-time Anomaly Spike alert banner/toast; build `RulesAdminPage` (edit thresholds, toggle rules, trigger "Simulate Attack Burst" button for live demos) and `UsersAdminPage`.
- **Done Criteria:** Triggering "Simulate Attack Burst" from the Admin panel visibly spikes traffic on the trend chart, fires an anomaly spike alert banner, lights up the Geo Map, and escalates incidents automatically.

### Phase 6: Testing, DevOps CI/CD & Demo Polish
- **Goals:** Harden reliability, automate checks, and prepare a bulletproof hackathon presentation.
- **Tasks:**
  1. Write backend unit & integration tests (`pytest`): RBAC permissions, sliding-window rule triggering, cooldown deduplication, incident state machine, anomaly spike math.
  2. Write frontend component/smoke tests (`Vitest` / `React Testing Library`) + production Docker build check.
  3. Set up `.github/workflows/ci.yml` to run backend tests, frontend type-check/build, and linters on every push/PR.
  4. Write a concise `README.md` with setup instructions, architecture diagram, default demo credentials, and screenshots.
  5. Rehearse a 5-minute end-to-end live demo script.
- **Done Criteria:** Green CI pipeline, clean `docker compose up --build` from scratch, zero console/runtime errors during a 5-minute burst demo.

---

## 9. Testing & Verification Strategy

| Test Layer | What to Verify | Tools |
| :--- | :--- | :--- |
| **Backend Unit Tests** | Rule threshold evaluation, cooldown deduplication, Z-score anomaly calculation, state transition validation (`Resolved` cannot jump back arbitrarily without rules). | `pytest`, `pytest-django`, `fakeredis` |
| **API & RBAC Integration** | Login/JWT flow, `403` when Analyst hits `/admin/*`, log ingestion -> Mongo write, incident assignment & audit log creation. | DRF `APIClient`, `pytest` |
| **WebSocket Tests** | Authenticated WS connection succeeds, unauthenticated rejected, `incident.created` reaches subscribed clients. | `channels.testing.WebsocketCommunicator` |
| **Frontend Checks** | TypeScript strict compilation (`tsc --noEmit`), production Vite bundle (`npm run build`), key UI state renders. | `tsc`, `eslint`, `vitest` |
| **End-to-End Demo Test** | Full Docker Compose stack running -> trigger burst -> verify log -> incident -> remediation -> resolution -> MTTD/MTTR update. | Manual / Playwright smoke test |

---

## 10. Hackathon Live Demo Script (5-Minute Walkthrough)

1. **Login & RBAC (30s):** Sign in as **Analyst** first to show streamlined triage view (Admin tabs hidden), then switch/demonstrate **Admin** capabilities.
2. **Live Dashboard & Geo Map (60s):** Show steady simulated traffic streaming in real time—attack trends, severity split, top attacker IPs, and global Geo Map markers.
3. **Trigger Attack Burst & Anomaly Spike (90s):** From Admin Simulator Controls, trigger a coordinated **Brute Force + SQLi Burst**. Watch the events/min surge, the **Anomaly Spike Banner** trigger, and new `HIGH`/`CRITICAL` incidents appear instantaneously.
4. **Incident Lifecycle & Automated Remediation (90s):** Claim an open SQLi incident (`Open -> In Progress`), inspect correlated raw MongoDB logs, review the **OWASP A03 / MITRE ATT&CK** remediation checklist, add resolution notes, and mark it `Resolved`.
5. **Metrics Impact (30s):** Return to the Dashboard to show updated **Active Incidents**, **Analyst Activity**, and **MTTR** metrics reflected live.
