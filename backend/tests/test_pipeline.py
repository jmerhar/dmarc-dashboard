"""From report files to stored reports, one transaction each."""

from __future__ import annotations

import errno
import gzip
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from jigkit.db import create_engine, create_sessionmaker
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from dmarc_dashboard.ingest import pipeline, store
from dmarc_dashboard.ingest.extract import open_report
from dmarc_dashboard.ingest.pipeline import Tally, ingest_all
from dmarc_dashboard.ingest.types import ReportFile
from dmarc_dashboard.models import Base

FIXTURES = Path(__file__).parent / "fixtures" / "reports"


@pytest.fixture
async def sessionmaker(data_dir: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A schema in the throwaway data directory."""
    engine = create_engine(f"sqlite+aiosqlite:///{data_dir / 'test.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield create_sessionmaker(engine)
    await engine.dispose()


def fixture(name: str) -> ReportFile:
    """A fixture report, gzipped as reporters send them."""
    return open_report(f"{name}.xml.gz", gzip.compress((FIXTURES / f"{name}.xml").read_bytes()))


async def test_reports_are_kept_and_the_rest_counted(sessionmaker, data_dir: Path) -> None:
    junk = ReportFile(filename="notes.xml", data=b"<notes/>", xml=b"<notes/>")
    files = [fixture("rfc7489"), junk, fixture("ses"), fixture("rfc7489")]

    tally = await ingest_all(sessionmaker, data_dir, files, "import:")

    assert (tally.new, tally.duplicate) == (2, 1)
    assert tally.domains == {"example.com"}
    assert len(tally.report_ids) == 2
    assert [name for name, _ in tally.failed] == ["notes.xml"]


async def test_a_tally_carries_over_batches(sessionmaker, data_dir: Path) -> None:
    tally = Tally()
    await ingest_all(sessionmaker, data_dir, [fixture("rfc7489")], "import:", tally)
    await ingest_all(sessionmaker, data_dir, [fixture("microsoft")], "import:", tally)
    assert tally.new == 2


async def test_anything_the_parser_raises_counts_the_file_as_not_a_report(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def parse(xml: bytes):
        """Fail as a parser bug triggered by a stranger's content would."""
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(pipeline, "parse_report", parse)

    tally = await ingest_all(sessionmaker, data_dir, [fixture("ses")], "import:")

    assert tally.failed == [
        ("ses.xml.gz", "could not be parsed: RecursionError: maximum recursion depth exceeded")
    ]


async def test_a_report_that_cannot_be_archived_fails_alone(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_write = store._write_new

    def refuse_microsoft(directory: Path, name: str, data: bytes, digest: str):
        """Refuse one report's name, as a file system does for one too long."""
        if name.startswith("Example_Outlook!"):
            raise OSError(errno.ENAMETOOLONG, "File name too long")
        return real_write(directory, name, data, digest)

    monkeypatch.setattr(store, "_write_new", refuse_microsoft)

    tally = await ingest_all(
        sessionmaker, data_dir, [fixture("microsoft"), fixture("ses")], "import:"
    )

    assert tally.new == 1
    assert tally.failed == [("microsoft.xml.gz", "could not be archived: File name too long")]


async def test_an_archive_that_cannot_be_written_at_all_stops_the_import(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(directory: Path, name: str, data: bytes, digest: str):
        """Fail as a full disk does."""
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(store, "_write_new", full)

    with pytest.raises(OSError, match="No space left on device"):
        await ingest_all(sessionmaker, data_dir, [fixture("ses")], "import:")
