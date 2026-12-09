
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker


# Resolve the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Load database configuration from the project .env file.
load_dotenv(PROJECT_ROOT / ".env")

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing. Check your project .env file."
    )


# PostgreSQL database engine.
engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)


# Database session configuration.
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


# SQLAlchemy declarative base.
Base = declarative_base()


# FastAPI database dependency.
def get_db():
    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()
