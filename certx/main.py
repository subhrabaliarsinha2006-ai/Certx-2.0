
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI

from certx.database.database import Base, engine

from certx.models.scan_history import ScanHistory
from certx.models.monitored_domain import MonitoredDomain
from certx.models.alert import Alert

from certx.api.routes.scan import router as scan_router
from certx.api.routes.monitoring import router as monitoring_router
from certx.api.routes.alerts import router as alerts_router
from certx.api.routes.metrics import router as metrics_router

from certx.monitoring.scheduler import start_scheduler, stop_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):

    Base.metadata.create_all(bind=engine)

    print("CERTX DATABASE TABLES INITIALIZED")

    start_scheduler()

    yield

    stop_scheduler()


app = FastAPI(
    title="CertX",
    description="Cloud-Native TLS Security Monitoring and Certificate Lifecycle Management Platform",
    version="1.0.0",
    lifespan=lifespan
)


@app.get("/")
async def home():
    return {
        "project": "CertX",
        "message": "Welcome to CertX TLS Security Platform",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "CertX API",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


app.include_router(scan_router)
app.include_router(monitoring_router)
app.include_router(alerts_router)
app.include_router(metrics_router)
