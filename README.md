# CertX 2.0
### TLS Security Monitoring and Infrastructure Observability

CertX is a project I am building to monitor the security of public-facing TLS endpoints. It scans certificates, checks for common security issues, keeps a record of scan results, and generates alerts when it finds potential problems.

I started this project with the goal of understanding how TLS security monitoring works in practice. As I develop it further, I want to explore distributed systems, cloud infrastructure, and better ways to detect unusual changes in TLS configurations.

**Current status:** The basic monitoring platform is implemented and under active development. TLS scanning, risk assessment, domain monitoring, alert management, and Prometheus metrics are currently working. Distributed processing, anomaly detection, and cloud deployment are part of the next development stages.

## 1. What CertX Can Do

The current version includes:

- **TLS scanning:** Connects to public-facing endpoints and collects certificate and connection details.
- **Certificate verification:** Checks whether certificates are trusted and match the requested hostname.
- **Risk assessment:** Evaluates certificate expiry, TLS versions, public-key configuration, and verification results.
- **Domain monitoring:** Allows users to register domains for regular security checks.
- **Scan history:** Saves scan results in a database so they can be reviewed later.
- **Alert management:** Generates alerts for security findings and allows them to be acknowledged or resolved.
- **Prometheus metrics:** Tracks scan activity, failures, alerts, and scan duration.
- **REST API:** Provides access to the platform through a FastAPI application.

## 2. Technologies Used

| Component | Technology |
|---|---|
| Programming language | Python |
| Backend framework | FastAPI |
| TLS scanning | Python SSL, Cryptography |
| Database | SQLite |
| ORM | SQLAlchemy |
| Scheduled tasks | APScheduler |
| Metrics | Prometheus Client |
| Testing | Pytest, HTTPX |
| API server | Uvicorn |

## 3. How the Current System Works

The application is currently built around a FastAPI backend. When a scan is requested, the scanner connects to the endpoint and collects TLS certificate information. That information is passed to the risk assessor, which checks for potential security problems.

The results are stored in the database. The monitoring service handles recurring scans and creates alerts when it detects findings. Prometheus metrics are exposed separately through the `/metrics` endpoint.

### Current architecture

```text
                 Client
                   |
                   v
              FastAPI API
                   |
        +----------+----------+
        |          |          |
        v          v          v
   TLS Scanner  Monitoring  Alert
        |        Service    Management
        v          |
   Risk Assessor   |
        |          |
        +-----+----+
              |
              v
           SQLite
              |
       +------+------+
       |             |
       v             v
  Scan History   Domain & Alert
                   Records

           Prometheus
                |
                v
             /metrics
```

At the moment, the application uses SQLite and an in-process scheduler. I plan to improve this architecture as the project moves towards distributed processing.

## 4. API Endpoints

The following endpoints are currently implemented:

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Basic application information |
| GET | `/health` | Check application health |
| POST | `/scan/` | Scan a TLS endpoint |
| GET | `/scan/history` | View previous scans |
| GET | `/scan/history/{scan_id}` | View a specific scan |
| GET | `/scan/expiring` | Find certificates approaching expiry |
| POST | `/monitoring/domains` | Add a domain for monitoring |
| GET | `/monitoring/domains` | View monitored domains |
| DELETE | `/monitoring/domains/{domain_id}` | Deactivate a monitored domain |
| POST | `/monitoring/run` | Run monitoring manually |
| GET | `/monitoring/history` | View monitoring history |
| GET | `/alerts/` | View security alerts |
| PATCH | `/alerts/{alert_id}/acknowledge` | Acknowledge an alert |
| PATCH | `/alerts/{alert_id}/resolve` | Resolve an alert |
| GET | `/metrics` | View Prometheus metrics |

The interactive API documentation is available at:

`http://127.0.0.1:8000/docs`

## 5. Running the Project Locally

### Prerequisites

- Python 3.13
- Git

### Clone the repository

```bash
git clone <repository-url>
cd <repository-folder>
```

### Create a virtual environment

```bash
python -m venv .venv
```

### Activate it (Windows PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
```

### Install dependencies

```bash
python -m pip install -r requirements-dev.txt
```

### Start the application

```bash
python -m uvicorn certx.main:app --reload
```

### Run the tests

```bash
python -m pytest -v
```

## 6. Monitoring and Metrics

CertX currently exposes metrics through:

`http://127.0.0.1:8000/metrics`

The metrics cover:

- Total scans
- Successful scans
- Failed scans
- Active monitored domains
- Alert counts
- Scan duration

I also plan to add Grafana dashboards and OpenTelemetry tracing to get a better understanding of what happens inside the application, especially when distributed workers are introduced.

## 7. Testing

I have added automated tests for the API, TLS scanner security checks, and risk assessment logic.

The current test suite has **24 passing tests**.

I will continue adding tests as new features are introduced, particularly for worker failures, concurrent tasks, and the reliability of the monitoring system.

## 8. What I Plan to Build Next

There are several areas I want to work on as the project develops:

- [ ] Move from SQLite to PostgreSQL and introduce Alembic migrations.
- [ ] Build a distributed task-processing system with independent workers and a message queue.
- [ ] Add task retries and better handling of worker failures.
- [ ] Detect unusual TLS changes, such as unexpected certificate authority changes, SAN modifications, and handshake-latency spikes.
- [ ] Improve Prometheus metrics and create Grafana dashboards.
- [ ] Introduce OpenTelemetry for distributed tracing.
- [ ] Containerize the application using Docker.
- [ ] Explore Kubernetes for deploying and scaling workers.
- [ ] Run performance and load tests to measure system behaviour under different workloads.
- [ ] Improve security through additional testing and threat modelling.

These are planned improvements, not features currently available in the application.

## 9. Security Considerations

The current scanner validates hostnames, checks resolved IP addresses, verifies TLS certificates, and uses connection timeouts.

There are still security limitations to address before considering the application suitable for production use. In particular, DNS rebinding and time-of-check/time-of-use issues need further attention.

The current version also does not yet include distributed coordination or a complete production authentication and access-control system.

I intend to address these limitations as part of the next development stages.

---

**CertX is an ongoing engineering project.** My focus is to build it step by step, understand the problems behind each design decision, and validate improvements through testing and measurable results.