"""The command line: each command's dispatch, its exit status, and what it prints.

The commands run for real against a SQLite database in the test's data directory. One test
migrates that database with Alembic, so the schema check is proven against real revisions; the
rest build the schema from the models and let the check pass. Serving and the long-running
fetcher are replaced, since neither returns.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.testing.migrations import MigrationProject
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from dmarc_dashboard import cli, fetcher
from dmarc_dashboard.config import Settings
from dmarc_dashboard.ingest.extract import open_report
from dmarc_dashboard.ingest.pipeline import ingest
from dmarc_dashboard.ingest.store import ARCHIVE
from dmarc_dashboard.models import AppConfig, Base, Domain, Record, Report
from dmarc_dashboard.vault import KEY_FILE

pytestmark = pytest.mark.usefixtures("no_network")

FIXTURES = Path(__file__).parent / "fixtures" / "reports"
BACKEND = Path(__file__).parents[1]
ALEMBIC = BACKEND / "alembic"
NOT_CURRENT = (
    "dmarc-dashboard: the database is not at the current schema; start the web application, "
    "which applies the migrations, and try again\n"
)


def report(name: str) -> bytes:
    """A fixture report's XML."""
    return (FIXTURES / f"{name}.xml").read_bytes()


def zip_of(members: dict[str, bytes]) -> bytes:
    """A zip archive holding ``members``."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def settings(data_dir: Path) -> Settings:
    """Settings in the throwaway directory, with the migrations found from any working directory."""
    return Settings(data_dir=data_dir, static_dir=None, alembic_dir=ALEMBIC)


@pytest.fixture
def logging_configured(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> list[Settings]:
    """Route ``main`` to the test's settings, recording logging set-up instead of doing it.

    Real set-up would leave a handler on the root logger writing to this test's captured stream.
    """
    configured: list[tuple[Settings, str | None]] = []

    def configure(given: Settings, *, name: str | None = None) -> None:
        configured.append((given, name))

    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(cli, "configure_logging", configure)
    return configured


@pytest.fixture
def current(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let the schema check pass for a database built from the models."""

    async def schema_is_current(url: str, location: Any) -> bool:
        """Always current."""
        return True

    monkeypatch.setattr(cli, "schema_is_current", schema_is_current)


@pytest.fixture
def built(settings: Settings) -> Iterator[None]:
    """The schema, built from the models in the settings' database."""

    async def build() -> None:
        """Create every table, then let go of the database."""
        engine = create_engine(settings.resolved_database_url)
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(build())
    yield


async def reports(engine: AsyncEngine) -> list[Report]:
    """Every kept report, by reporter."""
    sessionmaker = create_sessionmaker(engine)
    async with session_scope(sessionmaker) as db:
        return list((await db.execute(select(Report).order_by(Report.org_name))).scalars())


def stored_reports(settings: Settings) -> list[tuple[str, str]]:
    """Every kept report's reporter and source, read in a loop of its own."""

    async def read() -> list[tuple[str, str]]:
        """Read and close."""
        engine = create_engine(settings.resolved_database_url)
        try:
            return [(row.org_name, row.source) for row in await reports(engine)]
        finally:
            await engine.dispose()

    return asyncio.run(read())


# --- Dispatch --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "reload"),
    [([], False), (["serve"], False), (["serve", "--reload"], True)],
)
def test_serving_is_the_default(
    monkeypatch: pytest.MonkeyPatch,
    logging_configured: list,
    settings: Settings,
    argv: list[str],
    reload: bool,
) -> None:
    served: list[tuple[str, Settings, bool]] = []
    monkeypatch.setattr(
        "jigkit.web.serve",
        lambda factory, given, *, reload: served.append((factory, given, reload)),
    )

    assert cli.main(argv) == 0

    assert served == [("dmarc_dashboard.api.app:create_app", settings, reload)]
    assert logging_configured == [(settings, None)]
    # Serving leaves the key to the application, which loads it in its lifespan.
    assert not (settings.data_dir / KEY_FILE).exists()


@pytest.mark.parametrize(("fresh", "status"), [(True, 0), (False, 1)])
def test_the_health_check_reports_the_heartbeat_without_logging(
    monkeypatch: pytest.MonkeyPatch, logging_configured: list, fresh: bool, status: int
) -> None:
    monkeypatch.setattr(fetcher, "heartbeat_is_fresh", lambda: fresh)

    assert cli.main(["fetcher-health"]) == status
    assert logging_configured == []


@pytest.mark.parametrize("argv", [["import", "report.xml"], ["reparse"], ["fetch"], ["dns-check"]])
def test_the_one_off_commands_log_to_a_file_of_their_own(
    logging_configured: list, settings: Settings, argv: list[str]
) -> None:
    cli.main(argv)

    assert logging_configured == [(settings, "cli")]


def test_the_fetcher_command_runs_the_service_with_the_key_loaded(
    monkeypatch: pytest.MonkeyPatch, logging_configured: list, settings: Settings
) -> None:
    started: list[Settings] = []

    async def run_forever(given: Settings) -> int:
        """Stand in for the service, which only returns when stopped."""
        started.append(given)
        return 0

    monkeypatch.setattr(fetcher, "run_forever", run_forever)

    assert cli.main(["fetcher"]) == 0

    assert started == [settings]
    assert (settings.data_dir / KEY_FILE).exists()
    assert logging_configured == [(settings, "fetcher")]


def test_an_unknown_command_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(["frobnicate"])
    assert raised.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_import_needs_a_path(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["import"])
    assert "PATH" in capsys.readouterr().err


# --- The schema check ------------------------------------------------------------------------


@pytest.mark.parametrize("argv", [["import", "report.xml"], ["reparse"], ["fetch"], ["dns-check"]])
def test_commands_refuse_a_database_that_was_never_migrated(
    logging_configured: list,
    settings: Settings,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    assert cli.main(argv) == 1

    captured = capsys.readouterr()
    assert captured.err == NOT_CURRENT
    assert captured.out == ""
    # The check does not create the database it found missing.
    assert not Path(settings.resolved_database_url.removeprefix("sqlite+aiosqlite:///")).exists()


@pytest.mark.parametrize(
    "argv", [["import", "report.xml"], ["reparse"], ["fetch"], ["dns-check"], ["fetcher"]]
)
def test_commands_without_the_migrations_say_where_they_looked(
    logging_configured: list,
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    nowhere = tmp_path / "nowhere"
    monkeypatch.setattr(
        cli, "get_settings", lambda: settings.model_copy(update={"alembic_dir": nowhere})
    )

    assert cli.main(argv) == 1

    assert capsys.readouterr().err == (
        f"dmarc-dashboard: there are no migrations at {nowhere} to check the database against; "
        "set ALEMBIC_DIR to the application's alembic directory\n"
    )


def test_the_migrations_are_found_where_the_image_keeps_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ALEMBIC_DIR", raising=False)
    assert Settings(data_dir=tmp_path).alembic_dir == Path("/app/alembic")
    monkeypatch.setenv("ALEMBIC_DIR", str(tmp_path))
    assert Settings(data_dir=tmp_path).alembic_dir == tmp_path


def test_commands_refuse_a_database_built_without_the_migrations(
    logging_configured: list, built: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["reparse"]) == 1
    assert capsys.readouterr().err == NOT_CURRENT


def test_import_works_on_a_migrated_database(
    logging_configured: list,
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    MigrationProject(BACKEND, database_filename=Settings.database_filename).alembic(
        settings.data_dir, "upgrade", "head"
    )
    path = tmp_path / "rfc7489.xml"
    path.write_bytes(report("rfc7489"))

    assert cli.main(["import", str(path)]) == 0

    assert capsys.readouterr().out == "1 new, 0 already kept, 0 not reports\n"
    assert stored_reports(settings) == [("example.net", "import:rfc7489.xml")]


# --- import ----------------------------------------------------------------------------------


def test_import_reads_a_directory_and_a_zip_archive_and_tallies_the_bad_file(
    logging_configured: list,
    built: None,
    current: None,
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "reports"
    (folder / "2023").mkdir(parents=True)
    (folder / "2023" / "ses.xml.gz").write_bytes(gzip.compress(report("ses")))
    (folder / "notes.xml").write_bytes(b"<notes>not a report</notes>")
    archive = tmp_path / "download.zip"
    archive.write_bytes(
        zip_of(
            {
                "DMARC/microsoft.xml": report("microsoft"),
                "DMARC/again.xml.gz": gzip.compress(report("ses")),
                "DMARC/broken.zip": b"PK\x03\x04 truncated",
            }
        )
    )

    status = cli.main(["import", str(folder), str(archive)])

    assert status == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "2 new, 1 already kept, 2 not reports"
    failed = sorted(line.split(":", 1)[0].strip() for line in lines[1:])
    assert failed == [f"{archive}", "notes.xml"]
    assert lines[1:] and all(line.startswith("  ") for line in lines[1:])
    assert any("DMARC/broken.zip" in line for line in lines[1:])
    assert stored_reports(settings) == [
        ("Example Outlook", "import:microsoft.xml"),
        ("Example SES", "import:ses.xml.gz"),
    ]


def test_import_of_only_reports_exits_0(
    logging_configured: list,
    built: None,
    current: None,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    first, second = tmp_path / "a.xml", tmp_path / "b.xml"
    first.write_bytes(report("dmarcbis"))
    second.write_bytes(report("dmarcbis"))

    assert cli.main(["import", str(first), str(second)]) == 0
    assert capsys.readouterr().out == "1 new, 1 already kept, 0 not reports\n"


def test_import_of_a_missing_path_is_a_failure(
    logging_configured: list,
    built: None,
    current: None,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing.xml"

    assert cli.main(["import", str(missing)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("0 new, 0 already kept, 1 not reports\n")
    assert str(missing) in out


# --- reparse ---------------------------------------------------------------------------------


async def keep(
    engine: AsyncEngine, data_dir: Path, filename: str, data: bytes, source: str
) -> None:
    """Keep one report as the fetcher or an import would."""
    sessionmaker: async_sessionmaker[AsyncSession] = create_sessionmaker(engine)
    await ingest(sessionmaker, data_dir, open_report(filename, data), source)


def test_reparse_rebuilds_the_rows_keeping_each_reports_source(
    logging_configured: list,
    built: None,
    current: None,
    settings: Settings,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def prepare() -> int:
        """Keep two reports, drop one record, and add a setting reparse must not touch."""
        engine = create_engine(settings.resolved_database_url)
        try:
            await keep(
                engine,
                settings.data_dir,
                "rfc7489.xml.gz",
                gzip.compress(report("rfc7489")),
                "imap:INBOX:7:3",
            )
            await keep(engine, settings.data_dir, "ses.xml", report("ses"), "import:ses.xml")
            sessionmaker = create_sessionmaker(engine)
            async with session_scope(sessionmaker, write=True) as db:
                record = (await db.execute(select(Record).limit(1))).scalar_one()
                await db.delete(record)
                db.add(AppConfig(id=1, fetch_interval_minutes=45))
            async with session_scope(sessionmaker) as db:
                records = len((await db.execute(select(Record))).scalars().all())
            return records
        finally:
            await engine.dispose()

    records_before = asyncio.run(prepare())
    # A report in the archive the database does not know of, as after a restore.
    loose = settings.data_dir / ARCHIVE / "example.com" / "2023" / "loose.xml"
    loose.write_bytes(report("microsoft"))

    assert cli.main(["reparse"]) == 0

    assert capsys.readouterr().out == "3 new, 0 already kept, 0 not reports\n"
    assert stored_reports(settings) == [
        ("Example Outlook", "import:loose.xml"),
        ("Example SES", "import:ses.xml"),
        ("example.net", "imap:INBOX:7:3"),
    ]
    # The loose file now lives under its report's name, once.
    assert not loose.exists()
    archived = sorted(p.name for p in (settings.data_dir / ARCHIVE).rglob("*") if p.is_file())
    assert len(archived) == 3
    assert any(name.startswith("Example_Outlook!") for name in archived)

    async def inspect() -> tuple[set[int], int, int, int]:
        """The new rows' ids, the records, the domains and the kept setting."""
        engine = create_engine(settings.resolved_database_url)
        try:
            sessionmaker = create_sessionmaker(engine)
            async with session_scope(sessionmaker) as db:
                ids = set((await db.execute(select(Report.id))).scalars())
                records = len((await db.execute(select(Record))).scalars().all())
                domains = len((await db.execute(select(Domain))).scalars().all())
                config = await db.get(AppConfig, 1)
                assert config is not None
                return ids, records, domains, config.fetch_interval_minutes
        finally:
            await engine.dispose()

    ids, records, domains, interval = asyncio.run(inspect())
    assert len(ids) == 3
    assert records == records_before + 1 + 1
    assert (domains, interval) == (1, 45)


def test_reparse_counts_archived_files_it_can_no_longer_read(
    logging_configured: list,
    built: None,
    current: None,
    settings: Settings,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = settings.data_dir / ARCHIVE / "example.com" / "2023"
    folder.mkdir(parents=True)
    (folder / "ses.xml").write_bytes(report("ses"))
    (folder / "notes.xml").write_bytes(b"<notes>not a report</notes>")
    (folder / "broken.xml.gz").write_bytes(b"\x1f\x8b truncated")

    assert cli.main(["reparse"]) == 1

    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "1 new, 0 already kept, 2 not reports"
    assert sorted(Path(line.split(":", 1)[0].strip()).name for line in lines[1:]) == [
        "broken.xml.gz",
        "notes.xml",
    ]


def test_reparse_refuses_without_an_archive(
    logging_configured: list,
    built: None,
    current: None,
    settings: Settings,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["reparse"]) == 1
    assert f"there is no archive at {settings.data_dir / ARCHIVE}" in capsys.readouterr().err


# --- fetch and dns-check ---------------------------------------------------------------------


def test_fetch_runs_one_round(
    logging_configured: list,
    built: None,
    current: None,
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fetcher, "default_alert_hook", lambda: None)

    assert cli.main(["fetch"]) == 0

    assert capsys.readouterr().out.startswith("fetch not_configured: 0 messages")
    assert (settings.data_dir / KEY_FILE).exists()


def test_dns_check_checks_every_domain(
    logging_configured: list,
    built: None,
    current: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fetcher, "default_alert_hook", lambda: None)

    assert cli.main(["dns-check"]) == 0
    assert capsys.readouterr().out == ""


def test_the_tally_lists_each_failure(capsys: pytest.CaptureFixture[str]) -> None:
    from dmarc_dashboard.ingest.pipeline import Tally

    tally = Tally(new=2, duplicate=1, failed=[("a.xml", "not XML"), ("b.zip", "empty")])

    cli.print_tally(tally)

    assert capsys.readouterr().out == (
        "2 new, 1 already kept, 2 not reports\n  a.xml: not XML\n  b.zip: empty\n"
    )


def test_the_parser_names_every_command() -> None:
    parser = cli.build_parser()
    commands = parser._subparsers._group_actions[0].choices  # type: ignore[union-attr]
    assert set(commands) == {
        "serve",
        "fetcher",
        "fetch",
        "dns-check",
        "fetcher-health",
        "import",
        "reparse",
    }
