
import pytest

from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from certx.main import app
from certx.database.database import Base, get_db
import certx.main as main_module


@pytest.fixture(autouse=True)
def isolated_test_database(tmp_path):

    # Create a fresh temporary SQLite database for each test.
    database_path = tmp_path / "test_certx.db"

    test_database_url = f"sqlite:///{database_path.as_posix()}"

    test_engine = create_engine(
        test_database_url,
        connect_args={"check_same_thread": False}
    )

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine
    )

    # Create all application tables in the test database.
    Base.metadata.create_all(bind=test_engine)

    # Preserve original application configuration.
    original_engine = main_module.engine
    original_start_scheduler = main_module.start_scheduler
    original_stop_scheduler = main_module.stop_scheduler

    # Prevent the production scheduler from starting during tests.
    main_module.engine = test_engine
    main_module.start_scheduler = lambda: None
    main_module.stop_scheduler = lambda: None

    # Override FastAPI database dependency.
    def override_get_db():
        db = TestSessionLocal()

        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    try:
        yield
    finally:
        # Restore original application configuration.
        app.dependency_overrides.pop(get_db, None)

        main_module.engine = original_engine
        main_module.start_scheduler = original_start_scheduler
        main_module.stop_scheduler = original_stop_scheduler

        test_engine.dispose()
