"""The command line: serving, the fetcher, and the maintenance commands.

``python -m dmarc_dashboard`` with no command serves the web application, which is what the
container runs by default. The other commands run beside it, in the same data directory::

    python -m dmarc_dashboard fetcher            # the companion service: fetch on a schedule
    python -m dmarc_dashboard fetch              # one round of fetching, now
    python -m dmarc_dashboard dns-check          # check every domain's DNS records, now
    python -m dmarc_dashboard import PATH...     # report files, directories or zip archives
    python -m dmarc_dashboard reparse            # rebuild the reports' rows from the archive
    python -m dmarc_dashboard fetcher-health     # the fetcher container's health check
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.logging import configure_logging
from jigkit.migrations import schema_is_current
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .config import Settings, get_settings
from .ingest.extract import open_report, report_files_in_path
from .ingest.parse import parse_report
from .ingest.pipeline import Tally, ingest_all
from .ingest.store import ARCHIVE, Stored, sha256, store_report
from .ingest.types import ReportError, ReportFile
from .models import Report
from .vault import load_vault


class SchemaNotCurrent(RuntimeError):
    """The database has not been migrated to what this code expects."""


def build_parser() -> argparse.ArgumentParser:
    """The command line's grammar."""
    parser = argparse.ArgumentParser(prog="dmarc-dashboard", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    serve = commands.add_parser("serve", help="serve the web application (the default)")
    serve.add_argument("--reload", action="store_true", help="reload on source changes")
    commands.add_parser("fetcher", help="fetch reports on a schedule until stopped")
    commands.add_parser("fetch", help="fetch new reports once")
    commands.add_parser("dns-check", help="check every domain's DNS records once")
    commands.add_parser("fetcher-health", help="exit 0 if the fetcher ticked recently")
    importing = commands.add_parser("import", help="import report files, folders or zip archives")
    importing.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    commands.add_parser("reparse", help="rebuild the reports' rows from the archived files")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command ``argv`` names; returns the process's exit status."""
    args = build_parser().parse_args(argv)
    command = args.command or "serve"
    if command == "fetcher-health":
        # Run every few seconds by the container's health check, so it logs nothing.
        from .fetcher import heartbeat_is_fresh

        return 0 if heartbeat_is_fresh() else 1
    settings = get_settings()
    configure_logging(settings, name=log_name(command))
    if command == "serve":
        from jigkit.web import serve

        # With no command at all, the serve subparser never ran and set none of its options.
        serve("dmarc_dashboard.api.app:create_app", settings, reload=getattr(args, "reload", False))
        return 0
    load_vault(settings.data_dir)
    try:
        if command == "import":
            return asyncio.run(import_paths(settings, args.paths))
        if command == "reparse":
            return asyncio.run(reparse(settings))
        from . import fetcher

        if command == "fetcher":
            return asyncio.run(fetcher.run_forever(settings))
        if command == "fetch":
            return asyncio.run(fetcher.run_once(settings, trigger="cli"))
        return asyncio.run(fetcher.check_dns_once(settings))
    except SchemaNotCurrent as problem:
        print(f"dmarc-dashboard: {problem}", file=sys.stderr)
        return 1


def log_name(command: str) -> str | None:
    """The log file a command writes to: None for the web application's own.

    Each process on the data directory keeps a file of its own, since two processes rotating one
    file lose lines: the web application, the fetcher service, and the one-off commands.
    """
    if command == "serve":
        return None
    return "fetcher" if command == "fetcher" else "cli"


def require_migrations(settings: Settings) -> None:
    """Refuse to start without the migrations to check the database's schema against."""
    if not settings.alembic_dir.is_dir():
        raise SchemaNotCurrent(
            f"there are no migrations at {settings.alembic_dir} to check the database against; "
            "set ALEMBIC_DIR to the application's alembic directory"
        )


async def require_current_schema(settings: Settings) -> None:
    """Refuse to work on a database the web application has not migrated yet."""
    require_migrations(settings)
    if not await schema_is_current(settings.resolved_database_url, settings.alembic_dir):
        raise SchemaNotCurrent(
            "the database is not at the current schema; start the web application, which "
            "applies the migrations, and try again"
        )


def print_tally(tally: Tally) -> None:
    """Say what a batch came to, and which files were not reports."""
    print(f"{tally.new} new, {tally.duplicate} already kept, {len(tally.failed)} not reports")
    for name, reason in tally.failed:
        print(f"  {name}: {reason}")


async def import_paths(settings: Settings, paths: Sequence[Path]) -> int:
    """Import every report under ``paths``; exits 1 when any file was not a report."""
    await require_current_schema(settings)
    engine = create_engine(settings.resolved_database_url)
    try:
        sessionmaker = create_sessionmaker(engine)
        tally = Tally()
        for path in paths:
            files = report_files_in_path(
                path, on_error=lambda name, problem: tally.fail(name, str(problem))
            )
            await ingest_all(sessionmaker, settings.data_dir, files, "import:", tally)
    finally:
        await engine.dispose()
    print_tally(tally)
    return 1 if tally.failed else 0


async def reparse(settings: Settings) -> int:
    """Rebuild each report's rows from its archived file, keeping where it came from.

    For when the parser learns something new. Each report is replaced in a transaction of its
    own, so a run that stops part way leaves every report either as it was or rebuilt. A file
    whose report now takes another name is moved to it. Reports whose file has gone from the
    archive are kept as they are. Alerts, DNS checks, labels and settings are not touched.
    """
    await require_current_schema(settings)
    archive = settings.data_dir / ARCHIVE
    if not archive.is_dir():
        print(f"dmarc-dashboard: there is no archive at {archive}", file=sys.stderr)
        return 1
    engine = create_engine(settings.resolved_database_url)
    tally = Tally()
    try:
        sessionmaker = create_sessionmaker(engine)
        for path in sorted(archive.rglob("*")):
            if not path.is_file() or path.name.startswith("."):
                continue
            try:
                file = open_report(path.name, path.read_bytes())
                tally.add(await _rebuild(sessionmaker, settings.data_dir, file, path))
            except ReportError as problem:
                tally.fail(str(path.relative_to(settings.data_dir)), str(problem))
    finally:
        await engine.dispose()
    print_tally(tally)
    return 1 if tally.failed else 0


async def _rebuild(
    sessionmaker: async_sessionmaker[AsyncSession], data_dir: Path, file: ReportFile, path: Path
) -> Stored:
    """Replace the rows of the report ``file``, read from ``path``, with freshly parsed ones."""
    report = parse_report(file.xml)
    digest = sha256(file.data)
    async with session_scope(sessionmaker, write=True) as db:
        old = (
            (
                await db.execute(
                    select(Report).where(
                        or_(
                            Report.sha256 == digest,
                            (Report.org_name == report.org_name)
                            & (Report.report_id == report.report_id),
                        )
                    )
                )
            )
            .scalars()
            .all()
        )
        source = old[0].source if old else f"import:{file.filename}"
        old_paths = {data_dir / row.file_path for row in old} | {path}
        for row in old:
            await db.delete(row)
        await db.flush()
        stored = await store_report(db, data_dir, file, report, source)
        new_path = data_dir / (await db.get(Report, stored.report_id)).file_path
    for old_path in old_paths:
        if old_path != new_path and old_path.exists():
            old_path.unlink()
    return stored
