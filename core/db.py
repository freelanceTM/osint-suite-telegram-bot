"""Persistence layer (audit Phase 3: "there is no database at all").

Tables: users, scans, results — with the `(user_id, created_at)` indexes the
audit asked for, plus an idempotency lookup on `(user_id, target, target_type)`.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    delete,
    func,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from core.config import get_settings
from core.logging_conf import get_logger

logger = get_logger(__name__)


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    scans_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scans: Mapped[list[Scan]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    module_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")
    total_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    execution_time_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="scans")
    results: Mapped[list[Result]] = relationship(back_populates="scan", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_scans_user_created", "user_id", "created_at"),
        Index("ix_scans_idempotency", "user_id", "target", "target_type", "created_at"),
    )


class Result(Base):
    __tablename__ = "results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(32), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    source: Mapped[str] = mapped_column(String(256), nullable=False)
    category: Mapped[str] = mapped_column(String(128), nullable=False, default="General")
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="results")

    __table_args__ = (Index("ix_results_scan", "scan_id"),)


_engine = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def get_engine():
    global _engine
    if _engine is None:
        url = get_settings().database_url
        if url.startswith("sqlite") and ":memory:" not in url:
            # ensure parent dir exists for file-backed sqlite
            from pathlib import Path

            raw = url.split("///")[-1]
            Path(raw).parent.mkdir(parents=True, exist_ok=True)
        _engine = create_async_engine(url, echo=False, future=True, pool_pre_ping=True)
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    global _sessionmaker
    if _sessionmaker is None:
        _sessionmaker = async_sessionmaker(get_engine(), expire_on_commit=False, class_=AsyncSession)
    return _sessionmaker


async def init_db() -> None:
    """Create tables if absent (Alembic owns migrations in production)."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database ready: %s", get_settings().database_url.split("://")[0])


async def dispose_db() -> None:
    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


async def upsert_user(user_id: int, username: str | None, is_admin: bool = False) -> None:
    async with get_sessionmaker()() as session, session.begin():
        user = await session.get(User, user_id)
        if user is None:
            session.add(User(id=user_id, username=username, is_admin=is_admin))
        else:
            user.username = username or user.username
            user.is_admin = is_admin or user.is_admin
            user.last_seen_at = _utcnow()


async def find_recent_scan(user_id: int, target: str, target_type: str, window_seconds: int) -> Scan | None:
    """Idempotency: same (user, target, type) inside the window => reuse."""
    if window_seconds <= 0:
        return None
    cutoff = _utcnow() - timedelta(seconds=window_seconds)
    async with get_sessionmaker()() as session:
        stmt = (
            select(Scan)
            .where(
                Scan.user_id == user_id,
                Scan.target == target,
                Scan.target_type == target_type,
                Scan.status == "done",
                Scan.created_at >= cutoff,
            )
            .order_by(Scan.created_at.desc())
            .limit(1)
        )
        return (await session.execute(stmt)).scalar_one_or_none()


async def record_scan(report: Any, user_id: int) -> None:
    """Persist a finished ScanReport (+ its records)."""
    async with get_sessionmaker()() as session, session.begin():
        user = await session.get(User, user_id)
        if user is None:
            user = User(id=user_id)
            session.add(user)
        user.scans_total += 1
        user.last_seen_at = _utcnow()

        scan = Scan(
            id=report.scan_id,
            user_id=user_id,
            target=report.target[:512],
            target_type=report.target_type.value,
            module_name=report.module_name[:128],
            status="error" if report.error_message else "done",
            total_found=report.total_found,
            total_scanned=report.total_scanned,
            execution_time_seconds=report.execution_time_seconds,
            error_message=report.error_message,
        )
        session.add(scan)
        for rec in report.records:
            session.add(
                Result(
                    scan_id=report.scan_id,
                    source=rec.source[:256],
                    category=rec.category[:128],
                    status=rec.status.value,
                    url=rec.url,
                    title=rec.title,
                    details=rec.details or {},
                )
            )


async def get_user_scans(user_id: int, limit: int = 10) -> Sequence[Scan]:
    async with get_sessionmaker()() as session:
        stmt = select(Scan).where(Scan.user_id == user_id).order_by(Scan.created_at.desc()).limit(limit)
        return (await session.execute(stmt)).scalars().all()


async def count_user_scans(user_id: int) -> int:
    async with get_sessionmaker()() as session:
        stmt = select(func.count()).select_from(Scan).where(Scan.user_id == user_id)
        return int((await session.execute(stmt)).scalar_one())


async def delete_user_data(user_id: int) -> dict[str, int]:
    """GDPR Art. 17 / 152-ФЗ erasure. Returns counts of deleted rows."""
    async with get_sessionmaker()() as session, session.begin():
        scan_ids = (await session.execute(select(Scan.id).where(Scan.user_id == user_id))).scalars().all()
        results_deleted = 0
        if scan_ids:
            res = await session.execute(delete(Result).where(Result.scan_id.in_(scan_ids)))
            results_deleted = int(getattr(res, "rowcount", 0) or 0)
        scans_res = await session.execute(delete(Scan).where(Scan.user_id == user_id))
        users_res = await session.execute(delete(User).where(User.id == user_id))
        return {
            "results": results_deleted,
            "scans": int(getattr(scans_res, "rowcount", 0) or 0),
            "users": int(getattr(users_res, "rowcount", 0) or 0),
        }


async def purge_older_than(days: int) -> int:
    """Retention policy for personal data."""
    cutoff = _utcnow() - timedelta(days=days)
    async with get_sessionmaker()() as session, session.begin():
        scan_ids = (await session.execute(select(Scan.id).where(Scan.created_at < cutoff))).scalars().all()
        if not scan_ids:
            return 0
        await session.execute(delete(Result).where(Result.scan_id.in_(scan_ids)))
        res = await session.execute(delete(Scan).where(Scan.id.in_(scan_ids)))
        return int(getattr(res, "rowcount", 0) or 0)
