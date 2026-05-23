"""
db/database.py

Asynchronous SQLAlchemy configuration for DoH Sentinel.
Sets up the SQLite async engine and session factory.
"""

import os
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy.orm import declarative_base

from utils.logger import setup_logger

logger = setup_logger("database")

# Database URL configuration (Phase 1: SQLite)
DB_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./doh_sentinel.db")

# Create Async Engine
engine = create_async_engine(
    DB_URL,
    echo=False,  # Set to True for SQL query debugging
    future=True,
    connect_args={"check_same_thread": False} if "sqlite" in DB_URL else {}
)

# Create Session Factory
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

Base = declarative_base()

async def init_db():
    """Initializes the database schema on application startup."""
    try:
        from db.models import IncidentModel # Ensure models are loaded
        async with engine.begin() as conn:
            # Create all tables (Phase 1 only, use Alembic for Phase 2+)
            await conn.run_sync(Base.metadata.create_all)
        logger.info("Database initialized and schema verified successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
