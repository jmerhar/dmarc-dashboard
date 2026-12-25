"""Keeping reports: the archive on disk, the rows, and duplicates."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jigkit.db import create_engine, create_sessionmaker, session_scope
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from dmarc_dashboard.ingest import store
from dmarc_dashboard.ingest.store import archive_name, extension, safe_name, store_report
from dmarc_dashboard.ingest.types import (
    AuthResult,
    PolicyOverride,
    PublishedPolicy,
    Record,
    Report,
    ReportError,
    ReportFile,
)
from dmarc_dashboard.models import AuthResult as AuthResultRow
from dmarc_dashboard.models import Base, Domain
from dmarc_dashboard.models import Record as RecordRow
from dmarc_dashboard.models import Report as ReportRow

BEGIN = datetime(2026, 3, 1, tzinfo=UTC)
END = datetime(2026, 3, 1, 23, 59, 59, tzinfo=UTC)


def a_report(report_id: str = "r-1", org: str = "receiver.example", domain: str = "example.com"):
    """A report with one record carrying both kinds of authentication result."""
    return Report(
        org_name=org,
        org_email="dmarc@receiver.example",
        report_id=report_id,
        begin=BEGIN,
        end=END,
        policy=PublishedPolicy(domain=domain, p="reject", sp="quarantine", pct=100, adkim="r"),
        records=(
            Record(
                source_ip="192.0.2.10",
                count=3,
                disposition="none",
                dkim="pass",
                spf="fail",
                header_from=domain,
                envelope_from="bounce.esp.example",
                reasons=(PolicyOverride("forwarded", "via a list"),),
                auth_results=(
                    AuthResult("dkim", domain, "pass", selector="s1"),
                    AuthResult("spf", "bounce.esp.example", "pass", scope="mfrom"),
                ),
            ),
        ),
        version="1.0",
        errors=("one record skipped",),
    )


def a_file(data: bytes = b"<feedback/>", name: str = "report.xml") -> ReportFile:
    """A report file whose bytes stand for what arrived."""
    return ReportFile(filename=name, data=data, xml=b"<feedback/>")


@pytest.fixture
async def sessionmaker(data_dir: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A schema in the throwaway data directory."""
    engine = create_engine(f"sqlite+aiosqlite:///{data_dir / 'test.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield create_sessionmaker(engine)
    await engine.dispose()


async def keep(sessionmaker, data_dir, file, report, source="import:report.xml"):
    """Store one report in a transaction of its own."""
    async with session_scope(sessionmaker) as db:
        return await store_report(db, data_dir, file, report, source)


async def count(sessionmaker, model) -> int:
    """How many rows ``model``'s table holds."""
    async with session_scope(sessionmaker) as db:
        return (await db.execute(select(func.count()).select_from(model))).scalar_one()


async def test_a_new_report_is_archived_and_stored(sessionmaker, data_dir: Path) -> None:
    stored = await keep(sessionmaker, data_dir, a_file(b"\x1f\x8b gzip bytes"), a_report())

    assert stored.status == "new"
    assert stored.domain == "example.com"
    async with session_scope(sessionmaker) as db:
        row = await db.get(ReportRow, stored.report_id)
        assert row is not None
        assert row.domain.name == "example.com"
        assert (
            row.file_path
            == "reports/example.com/2026/receiver.example!example.com!1772323200!1772409599.xml.gz"
        )
        assert (row.p, row.sp, row.pct, row.adkim, row.aspf) == (
            "reject",
            "quarantine",
            100,
            "r",
            None,
        )
        assert row.errors == ["one record skipped"]
        assert row.source == "import:report.xml"
        record = (await db.execute(select(RecordRow))).scalar_one()
        assert record.reasons == [{"type": "forwarded", "comment": "via a list"}]
        assert sorted((a.kind, a.selector, a.scope) for a in record.auth_results) == [
            ("dkim", "s1", None),
            ("spf", None, "mfrom"),
        ]
    assert (data_dir / row.file_path).read_bytes() == b"\x1f\x8b gzip bytes"


async def test_the_same_bytes_are_a_duplicate(sessionmaker, data_dir: Path) -> None:
    first = await keep(sessionmaker, data_dir, a_file(), a_report())
    second = await keep(sessionmaker, data_dir, a_file(), a_report(report_id="other"))

    assert second.status == "duplicate"
    assert second.report_id == first.report_id
    assert await count(sessionmaker, ReportRow) == 1


async def test_the_same_reporter_and_id_are_a_duplicate(sessionmaker, data_dir: Path) -> None:
    await keep(sessionmaker, data_dir, a_file(b"<a/>"), a_report())
    second = await keep(sessionmaker, data_dir, a_file(b"<b/>"), a_report())

    assert second.status == "duplicate"
    assert await count(sessionmaker, RecordRow) == 1
    assert await count(sessionmaker, AuthResultRow) == 2


async def test_another_reporters_id_is_a_different_report(sessionmaker, data_dir: Path) -> None:
    await keep(sessionmaker, data_dir, a_file(b"<a/>"), a_report())
    second = await keep(sessionmaker, data_dir, a_file(b"<b/>"), a_report(org="other.example"))

    assert second.status == "new"
    assert await count(sessionmaker, Domain) == 1


async def test_two_reports_with_one_name_keep_both_files(sessionmaker, data_dir: Path) -> None:
    await keep(sessionmaker, data_dir, a_file(b"<a/>"), a_report("r-1"))
    second = await keep(sessionmaker, data_dir, a_file(b"<b/>"), a_report("r-2"))

    async with session_scope(sessionmaker) as db:
        row = await db.get(ReportRow, second.report_id)
    digest = store.sha256(b"<b/>")
    assert row.file_path.endswith(f"!1772409599!{digest[:12]}.xml")
    assert (data_dir / row.file_path).read_bytes() == b"<b/>"
    assert len(list((data_dir / "reports/example.com/2026").iterdir())) == 2


def test_a_file_already_holding_the_bytes_is_reused(tmp_path: Path) -> None:
    (tmp_path / "name.xml").write_bytes(b"<a/>")

    found = store._write_new(tmp_path, "name.xml", b"<a/>", "f" * 64)

    assert found == (tmp_path / "name.xml", False)
    assert [p.name for p in tmp_path.iterdir()] == ["name.xml"]


def test_a_file_written_under_a_free_name_is_created(tmp_path: Path) -> None:
    assert store._write_new(tmp_path, "name.xml", b"<a/>", "f" * 64) == (
        tmp_path / "name.xml",
        True,
    )


def test_a_third_report_under_a_taken_name_is_refused(tmp_path: Path) -> None:
    digest = "a" * 64
    (tmp_path / "name.xml").write_bytes(b"<1/>")
    (tmp_path / f"name!{digest[:12]}.xml").write_bytes(b"<2/>")

    with pytest.raises(FileExistsError):
        store._write_new(tmp_path, "name.xml", b"<3/>", digest)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["name!aaaaaaaaaaaa.xml", "name.xml"]


async def test_a_report_stored_by_another_process_first_is_a_duplicate(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check finds nothing, then the insert meets the other process's row."""
    report = a_report()
    await keep(sessionmaker, data_dir, a_file(b"<theirs/>"), report)
    real = store._existing
    calls = 0

    async def miss_once(db, parsed, digest):
        nonlocal calls
        calls += 1
        return None if calls == 1 else await real(db, parsed, digest)

    monkeypatch.setattr(store, "_existing", miss_once)
    stored = await keep(sessionmaker, data_dir, a_file(b"<mine/>"), report)

    assert stored.status == "duplicate"
    remaining = [p.read_bytes() for p in (data_dir / "reports/example.com/2026").iterdir()]
    assert remaining == [b"<theirs/>"]


async def test_an_integrity_error_that_is_not_a_duplicate_is_raised(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def nothing(db, parsed, digest):
        return None

    monkeypatch.setattr(store, "_existing", nothing)
    bad = replace(a_report(), records=(replace(a_report().records[0], count=None),))

    with pytest.raises(Exception, match="NOT NULL"):
        await keep(sessionmaker, data_dir, a_file(), bad)


async def test_a_racing_copy_of_the_same_bytes_leaves_the_winners_file(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loser found the winner's identical file in place, so the file is not the loser's."""
    report = a_report()
    first = await keep(sessionmaker, data_dir, a_file(b"<same/>"), report)
    real = store._existing
    calls = 0

    async def miss_once(db, parsed, digest):
        nonlocal calls
        calls += 1
        return None if calls == 1 else await real(db, parsed, digest)

    monkeypatch.setattr(store, "_existing", miss_once)
    stored = await keep(sessionmaker, data_dir, a_file(b"<same/>"), report)

    assert stored == replace(first, status="duplicate")
    async with session_scope(sessionmaker) as db:
        row = await db.get(ReportRow, first.report_id)
    assert (data_dir / row.file_path).read_bytes() == b"<same/>"


async def test_a_file_already_in_place_is_never_removed_by_a_losing_copy(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file holding these bytes before the call is not this call's to remove."""
    report = a_report()
    await keep(sessionmaker, data_dir, a_file(b"<theirs/>"), report)
    directory = data_dir / "reports/example.com/2026"
    digest = store.sha256(b"<mine/>")
    stem = archive_name(report, b"<mine/>").removesuffix(".xml")
    orphan = directory / f"{stem}!{digest[:12]}.xml"
    orphan.write_bytes(b"<mine/>")
    real = store._existing
    calls = 0

    async def miss_once(db, parsed, digest):
        nonlocal calls
        calls += 1
        return None if calls == 1 else await real(db, parsed, digest)

    monkeypatch.setattr(store, "_existing", miss_once)

    stored = await keep(sessionmaker, data_dir, a_file(b"<mine/>"), report)

    assert stored.status == "duplicate"
    assert orphan.read_bytes() == b"<mine/>"


async def test_a_file_created_by_the_loser_but_named_by_the_winner_is_kept(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loser created the file, and the winner's row, stored first, names it: it stays."""
    report = a_report()
    data = b"<same/>"
    async with session_scope(sessionmaker, write=True) as db:
        domain = Domain(name="example.com")
        db.add(domain)
        await db.flush()
        db.add(
            ReportRow(
                domain_id=domain.id,
                org_name="winner.example",
                report_id="w-1",
                begin=BEGIN,
                end=END,
                file_path=f"reports/example.com/2026/{archive_name(report, data)}",
                sha256=store.sha256(data),
                source="winner",
            )
        )
    real = store._existing
    calls = 0

    async def miss_once(db, parsed, digest):
        nonlocal calls
        calls += 1
        return None if calls == 1 else await real(db, parsed, digest)

    monkeypatch.setattr(store, "_existing", miss_once)

    stored = await keep(sessionmaker, data_dir, a_file(data), report)

    assert stored.status == "duplicate"
    kept = data_dir / "reports/example.com/2026" / archive_name(report, data)
    assert kept.read_bytes() == data


@pytest.mark.parametrize(
    ("data", "suffix"),
    [(b"PK\x03\x04rest", ".zip"), (b"\x1f\x8brest", ".xml.gz"), (b"<?xml", ".xml")],
)
def test_the_extension_follows_the_bytes(data: bytes, suffix: str) -> None:
    assert extension(data) == suffix


def test_names_are_safe_on_any_file_system() -> None:
    report = a_report(org="Mail / Receiver: Inc.", domain="..")
    assert archive_name(report, b"<x/>") == "Mail_Receiver_Inc!unknown!1772323200!1772409599.xml"


def test_a_short_name_is_kept_whole() -> None:
    assert safe_name("receiver.example", 16) == "receiver.example"


def test_a_long_name_keeps_its_start_and_a_digest_of_the_whole() -> None:
    first = safe_name("a" * 300 + "-one", 64)
    second = safe_name("a" * 300 + "-two", 64)

    assert len(first) == len(second) == 64
    assert first.startswith("a" * 53 + "~")
    assert first != second


async def test_a_long_reporter_and_domain_still_make_a_file_and_directory(
    sessionmaker, data_dir: Path
) -> None:
    domain = ("d" * 63 + ".") * 3 + "d" * 61
    report = a_report(org="Receiver " * 100, domain=domain)

    stored = await keep(sessionmaker, data_dir, a_file(), report)
    clash = await keep(sessionmaker, data_dir, a_file(b"<other/>"), replace(report, report_id="2"))

    async with session_scope(sessionmaker) as db:
        paths = [(await db.get(ReportRow, s.report_id)).file_path for s in (stored, clash)]
    for path in paths:
        directory, name = Path(path).parent.parent.name, Path(path).name
        assert len(directory.encode()) <= store.MAX_DIRECTORY_NAME
        assert len(name.encode()) <= 200
        assert (data_dir / path).is_file()
    assert directory.startswith("d" * 63 + ".")
    assert Path(paths[0]).name.startswith("Receiver_Receiver_")
    assert Path(paths[1]).name != Path(paths[0]).name


async def test_a_file_the_file_system_refuses_fails_only_its_report(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args, **kwargs):
        """Refuse the name, as a file system does for one too long."""
        raise OSError(63, "File name too long")

    monkeypatch.setattr(store, "_write_new", refuse)

    with pytest.raises(ReportError, match="could not be archived: File name too long"):
        await keep(sessionmaker, data_dir, a_file(), a_report())
    assert await count(sessionmaker, ReportRow) == 0


async def test_a_name_taken_by_two_other_reports_fails_only_this_one(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def taken(*args, **kwargs):
        """Find both names taken by other reports, as :func:`store._write_new` reports it."""
        raise FileExistsError("reports/x holds a different report")

    monkeypatch.setattr(store, "_write_new", taken)

    with pytest.raises(ReportError, match="could not be archived: reports/x holds a different"):
        await keep(sessionmaker, data_dir, a_file(), a_report())


@pytest.mark.parametrize("code", sorted(store._ENVIRONMENT_ERRORS))
async def test_an_archive_that_cannot_be_written_at_all_raises(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def fail(*args, **kwargs):
        """Fail as a full, read-only or unreachable disk does."""
        raise OSError(code, "the disk")

    monkeypatch.setattr(store, "_write_new", fail)

    with pytest.raises(OSError) as raised:
        await keep(sessionmaker, data_dir, a_file(), a_report())
    assert not isinstance(raised.value, ReportError)
    assert raised.value.errno == code


async def test_concurrent_copies_store_one_report(sessionmaker, data_dir: Path) -> None:
    """Writing transactions wait for each other rather than failing on the database's lock."""

    async def keep_writing():
        async with session_scope(sessionmaker, write=True) as db:
            return await store_report(db, data_dir, a_file(), a_report(), "import:report.xml")

    results = await asyncio.gather(*(keep_writing() for _ in range(3)))
    assert sorted(r.status for r in results) == ["duplicate", "duplicate", "new"]
    assert await count(sessionmaker, ReportRow) == 1


async def test_records_go_in_batches_each_keeping_its_own_results(
    sessionmaker, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(store, "INSERT_BATCH", 2)
    await keep(sessionmaker, data_dir, a_file(b"<first/>"), a_report("r-0"))
    template = a_report().records[0]
    records = tuple(
        replace(
            template,
            source_ip=f"192.0.2.{n}",
            auth_results=(AuthResult("dkim", "example.com", "pass", selector=f"s{n}"),) * (n % 3),
        )
        for n in range(5)
    )
    stored = await keep(
        sessionmaker, data_dir, a_file(b"<second/>"), replace(a_report("r-1"), records=records)
    )

    async with session_scope(sessionmaker) as db:
        rows = (
            await db.execute(
                select(RecordRow.source_ip, AuthResultRow.selector)
                .outerjoin(AuthResultRow, AuthResultRow.record_id == RecordRow.id)
                .where(RecordRow.report_id == stored.report_id)
                .order_by(RecordRow.id, AuthResultRow.id)
            )
        ).all()
    assert rows == [
        ("192.0.2.0", None),
        ("192.0.2.1", "s1"),
        ("192.0.2.2", "s2"),
        ("192.0.2.2", "s2"),
        ("192.0.2.3", None),
        ("192.0.2.4", "s4"),
    ]
    assert await count(sessionmaker, RecordRow) == 6
