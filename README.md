# CertX 2.0

### Cloud-Native TLS Security Monitoring, Certificate Lifecycle Management and Distributed Observability

CertX 2.0 is a Python-based TLS security monitoring platform designed to inspect TLS certificates, continuously monitor registered domains, assess certificate risk, detect changes in TLS configurations, and process monitoring workloads through a distributed task-processing architecture.

The project combines a FastAPI service, PostgreSQL persistence, RabbitMQ-based task delivery, background workers, certificate analysis, and Prometheus/Grafana observability.

> **Project status:** Active development. This repository demonstrates an implemented distributed monitoring architecture and its supporting reliability and observability components. It is not presented as a certified security product or a production-hardened deployment.

---

## Key capabilities

- **TLS certificate scanning:** Inspect remote TLS endpoints, certificate metadata, validity and connection properties.
- **TLS and STARTTLS support:** Configure supported connection modes and STARTTLS protocols.
- **Certificate trust configuration:** Use the default certificate trust configuration or configure additional CA bundles.
- **Certificate risk assessment:** Evaluate certificate and TLS security characteristics.
- **Continuous domain monitoring:** Register domains for scheduled monitoring and retrieve monitoring history.
- **TLS anomaly detection:** Identify changes in certificate fingerprints, issuers, Subject Alternative Names (SANs), and TLS protocol information against previous successful scans.
- **Distributed task processing:** Dispatch monitoring tasks through RabbitMQ and process them using background workers.
- **Task reliability:** Implement task retry handling, leases, worker heartbeats and recovery mechanisms.
- **Transactional outbox:** Persist outgoing task events and dispatch them asynchronously.
- **Alert management:** List, acknowledge and resolve monitoring alerts.
- **Observability:** Export application and worker metrics to Prometheus and visualize collected metrics with Grafana.

---

## Architecture

```mermaid
flowchart TD
    A[API Client] --> B[FastAPI Application]

    B --> C[TLS Scanner]
    C --> D[Certificate and TLS Analysis]
    D --> E[Risk Assessment]
    D --> F[Anomaly Detection]

    B --> G[PostgreSQL]
    B --> H[Monitoring Service]

    H --> G
    H --> I[Monitoring Task and Outbox]

    I --> J[Outbox Dispatcher]
    J --> K[RabbitMQ]
    K --> L[Monitoring Worker]

    L --> C
    L --> G

    B --> M[Prometheus Metrics]
    L --> M

    M --> N[Prometheus]
    N --> O[Grafana]
```

### Main components

| Component | Responsibility |
|---|---|
| FastAPI | HTTP API and application entry point |
| TLS Scanner | Remote TLS and supported STARTTLS inspection |
| Risk Assessor | Certificate and TLS risk evaluation |
| Anomaly Detector | Detect changes between successful scans |
| Monitoring Service | Domain monitoring and task orchestration |
| PostgreSQL | Persistent application data |
| RabbitMQ | Monitoring task message delivery |
| Outbox Dispatcher | Publish persisted task events |
| Monitoring Worker | Execute background monitoring tasks |
| Prometheus | Collect application and worker metrics |
| Grafana | Visualize Prometheus metrics |
| Alembic | Database schema migration management |

---

## Technology stack

| Area | Technologies |
|---|---|
| Language | Python 3.13 |
| API | FastAPI, Uvicorn |
| TLS and cryptography | Python SSL, cryptography |
| Database | PostgreSQL 17 |
| ORM | SQLAlchemy |
| Database migrations | Alembic |
| Scheduling | APScheduler |
| Message broker | RabbitMQ 4 |
| Messaging client | Pika |
| Metrics | Prometheus Client |
| Monitoring | Prometheus 3.5, Grafana 12.2 |
| Testing | Pytest, HTTPX |
| Infrastructure | Docker, Docker Compose |

Exact Python package versions are pinned in `requirements.txt` and `requirements-dev.txt`.

---

## Repository structure

```text
Certx-2.0/
│
├── certx/
│   ├── api/
│   │   └── routes/
│   │       ├── scan.py
│   │       ├── monitoring.py
│   │       ├── alerts.py
│   │       └── metrics.py
│   │
│   ├── core/
│   ├── database/
│   ├── metrics/
│   ├── models/
│   ├── monitoring/
│   ├── scanner/
│   ├── security/
│   ├── services/
│   └── workers/
│
├── deployment/
│   ├── grafana/
│   │   └── provisioning/
│   │       └── datasources/
│   └── prometheus/
│
├── migrations/
│   └── versions/
│
├── scripts/
│   ├── benchmark_distributed_workers.py
│   ├── benchmark_worker_scaling.py
│   ├── migrate_sqlite_to_postgres.py
│   └── run_outbox_dispatcher.py
│
├── tests/
│
├── docs/
│   └── benchmarks/
│
├── docker-compose.yml
├── alembic.ini
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
└── .env.example
```

---

## Prerequisites

Install the following before setting up the project:

- Python 3.13
- Git
- Docker Desktop with Docker Compose
- PowerShell on Windows, or an equivalent terminal

---

## Installation and configuration

### 1. Clone the repository

```bash
git clone https://github.com/subhrabaliarsinha2006-ai/Certx-2.0.git
cd Certx-2.0
```

### 2. Create a virtual environment

Windows PowerShell:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

### 4. Configure environment variables

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Edit `.env` and configure the PostgreSQL and RabbitMQ credentials.

Example configuration:

```dotenv
POSTGRES_USER=certx
POSTGRES_PASSWORD=replace_with_a_secure_password
POSTGRES_DB=certx_db

DATABASE_URL=postgresql+psycopg://certx:replace_with_a_secure_password@localhost:5432/certx_db

RABBITMQ_DEFAULT_USER=certx
RABBITMQ_DEFAULT_PASS=replace_with_a_secure_rabbitmq_password
```

Use strong, unique passwords for local or deployed environments. Ensure the database URL credentials match the PostgreSQL configuration.

Never commit `.env` or real credentials to Git.

### 5. Start infrastructure services

```powershell
docker compose up -d
```

This starts:

- PostgreSQL
- RabbitMQ
- Prometheus
- Grafana

Check container status:

```powershell
docker compose ps
```

### 6. Apply database migrations

After PostgreSQL is healthy, run:

```powershell
alembic upgrade head
```

Check the current migration:

```powershell
alembic current
```

---

## Running CertX

The API, monitoring worker and outbox dispatcher are separate processes.

Open separate terminals from the project root and activate the virtual environment in each.

### Terminal 1 — API server

```powershell
python -m uvicorn certx.main:app --host 0.0.0.0 --port 8000
```

API documentation:

- Swagger UI: http://127.0.0.1:8000/docs
- ReDoc: http://127.0.0.1:8000/redoc
- Health endpoint: http://127.0.0.1:8000/health

### Terminal 2 — Monitoring worker

```powershell
python -m certx.workers.monitoring_worker
```

The worker consumes monitoring tasks and executes background scans.

### Terminal 3 — Outbox dispatcher

```powershell
python .\scripts\run_outbox_dispatcher.py
```

The dispatcher publishes persisted outbox events to the messaging infrastructure.

---

## Infrastructure dashboards

Once the Docker services are running, access the local dashboards:

| Service | Local address |
|---|---|
| FastAPI | http://127.0.0.1:8000 |
| Swagger UI | http://127.0.0.1:8000/docs |
| RabbitMQ Management | http://127.0.0.1:15672 |
| Prometheus | http://127.0.0.1:9090 |
| Grafana | http://127.0.0.1:3000 |

Grafana is provisioned with Prometheus as its default data source.

Configure the Grafana login credentials according to your local Grafana setup.

---

## API reference

The following endpoints are exposed by the application.

### General

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API welcome and service information |
| GET | `/health` | Application health status |

### TLS scanning

| Method | Endpoint | Description |
|---|---|---|
| POST | `/scan/` | Execute a TLS scan |
| GET | `/scan/history` | Retrieve scan history |
| GET | `/scan/history/{scan_id}` | Retrieve a specific scan |
| GET | `/scan/expiring` | Retrieve certificates approaching expiry |

### Domain monitoring

| Method | Endpoint | Description |
|---|---|---|
| POST | `/monitoring/domains` | Register a monitored domain |
| GET | `/monitoring/domains` | List monitored domains |
| DELETE | `/monitoring/domains/{domain_id}` | Deactivate a monitored domain |
| POST | `/monitoring/run` | Trigger a monitoring run |
| GET | `/monitoring/history` | Retrieve monitoring history |

### Alert management

| Method | Endpoint | Description |
|---|---|---|
| GET | `/alerts/` | List alerts |
| PATCH | `/alerts/{alert_id}/acknowledge` | Acknowledge an alert |
| PATCH | `/alerts/{alert_id}/resolve` | Resolve an alert |

### Metrics

| Method | Endpoint | Description |
|---|---|---|
| GET | `/metrics` | Export Prometheus metrics |

---
## Distributed monitoring and reliability

CertX uses a distributed monitoring workflow to separate API requests from background monitoring execution.

The architecture includes:

1. Monitoring tasks persisted in PostgreSQL.
2. Transactional outbox events associated with task publication.
3. An independent outbox dispatcher.
4. RabbitMQ message delivery.
5. Background monitoring workers.
6. Task ownership and lease management.
7. Worker heartbeat and task recovery mechanisms.
8. Retry handling for unsuccessful task execution.

This design helps separate task creation, message publication and monitoring execution, while providing mechanisms to recover from worker interruptions and delivery failures.

---

## TLS security analysis

The scanning and security modules support:

- TLS endpoint inspection.
- Certificate metadata extraction.
- Certificate validity evaluation.
- Certificate trust verification.
- Supported STARTTLS connection modes.
- Configurable connection ports.
- Configurable certificate authority bundles.
- Certificate risk assessment.
- Detection of selected changes in previously observed TLS configurations.

### Custom CA bundles

CertX supports optional custom CA bundle configuration through environment variables.

Example:

```dotenv
CERTX_CA_BUNDLE_CERN=certificates/cern-ca-bundle.pem
CERTX_CA_BUNDLE_INTERNAL=certificates/internal-ca-bundle.pem
```

The corresponding certificate files must exist and be readable by the application.

These examples are placeholders. Do not commit private CA certificates or sensitive trust material.

---

## Observability and metrics

CertX exposes metrics for application and worker monitoring.

Prometheus is configured to scrape:

| Target | Address | Metrics path |
|---|---|---|
| CertX API | `host.docker.internal:8000` | `/metrics` |
| CertX Worker | `host.docker.internal:8001` | `/metrics` |

The configured scrape interval is 15 seconds.

Available metric categories include:

- Total scans.
- Successful and failed scans.
- Active monitored domains.
- Alert severity counters.
- Scan duration histograms.
- Worker and task execution metrics.
- Retry and failure-related metrics.

Prometheus data retention is configured for 15 days in Docker Compose.

Grafana uses the provisioned Prometheus data source for metric exploration and dashboard visualization.

---

## Database migrations

Database schema changes are managed using Alembic.

Migration files are stored in:

```text
migrations/versions/
```

Apply migrations:

```powershell
alembic upgrade head
```

Inspect migration status:

```powershell
alembic current
alembic heads
```

Create a new migration after an appropriate model change:

```powershell
alembic revision --autogenerate -m "describe schema change"
```

Review generated migrations before applying them.

---

## Testing

Install development dependencies:

```powershell
pip install -r requirements-dev.txt
```

Run the complete test suite:

```powershell
python -m pytest -v
```

Run an individual test module:

```powershell
python -m pytest tests/test_worker_reliability.py -v
```

The test suite covers areas including:

- TLS scanner validation.
- API behaviour.
- Monitoring services.
- TLS connection modes.
- Certificate and anomaly analysis.
- Task queue processing.
- Outbox publishing.
- Worker reliability and recovery.
- Concurrent task execution.

Run the tests against an appropriately configured test environment. Do not point destructive test operations at production data.

---

## Benchmarking

The repository contains scripts for distributed worker and scaling experiments:

```text
scripts/benchmark_distributed_workers.py
scripts/benchmark_worker_scaling.py
```

Benchmark outputs and supporting records are stored under:

```text
docs/benchmarks/
```

Benchmark results should be interpreted in the context of the recorded environment, worker count, task workload and measurement methodology.

---

## Security considerations and limitations

CertX is an active engineering project. The following considerations are important:

- Keep environment variables and credentials outside version control.
- Use trusted CA bundles and review custom trust configuration carefully.
- Restrict access to monitoring and infrastructure endpoints.
- Configure authentication and authorization before exposing the API to untrusted networks.
- Validate remote destinations and network access to reduce SSRF risks.
- Use appropriate timeouts and certificate verification.
- Protect PostgreSQL and RabbitMQ credentials.
- Review database migrations before applying them.
- Do not assume that certificate inspection alone establishes the complete security posture of a remote service.

The project does not claim comprehensive certificate revocation checking, Certificate Transparency monitoring, or production-grade authentication and authorization.

---

## Development status

CertX 2.0 brings together TLS scanning, certificate analysis, scheduled monitoring, distributed task execution, database persistence and observability.

Further engineering work can focus on:

- Expanded certificate lifecycle and trust analysis.
- Additional TLS protocol and STARTTLS coverage.
- Certificate revocation and Certificate Transparency integration.
- Authentication and role-based access control.
- Improved operational dashboards and alert delivery.
- Deployment hardening and automated integration testing.
- Further performance and failure-recovery experiments.

---

## License

No license has been specified in this repository yet. All rights are reserved by default unless a license is added.

---

**CertX 2.0 — Engineering secure, observable and resilient TLS monitoring systems.**
