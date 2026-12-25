"""The reports' API: the list, one report's records, and its archived file."""

from __future__ import annotations

import gzip
import io
import threading
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from analysis_helpers import DAY, Builder, dkim, failing, record, spf
from fastapi import FastAPI
from jigkit.db import session_scope
from sqlalchemy import update

from dmarc_dashboard.api.routers import reports
from dmarc_dashboard.api.routers.reports import content_disposition
from dmarc_dashboard.models import Report

pytestmark = pytest.mark.usefixtures("no_network")

XML = b'<?xml version="1.0"?>\n<feedback><report_metadata/></feedback>\n'


@asynccontextmanager
async def build(app: FastAPI) -> AsyncIterator[Builder]:
    """A :class:`Builder` writing to the application's database, committed when the block ends."""
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        yield Builder(db)


async def set_file_path(app: FastAPI, report_id: int, file_path: str) -> None:
    """Point a report's row at ``file_path``, relative to the data directory."""
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        await db.execute(update(Report).where(Report.id == report_id).values(file_path=file_path))


def zipped(data: bytes, name: str = "report.xml") -> bytes:
    """``data`` as the one member of a zip."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


async def archived(app: FastAPI, data_dir: Path, name: str, data: bytes) -> int:
    """A report whose archived file ``reports/example.com/<name>`` holds ``data``; its id."""
    relative = f"reports/example.com/{name}"
    path = data_dir / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    async with build(app) as b:
        report = await b.report("example.com", record())
    await set_file_path(app, report.id, relative)
    return report.id


@pytest.mark.parametrize("suffix", ["", "/1", "/1/file", "/1/xml"])
async def test_every_route_needs_a_login(new_client, app, suffix: str) -> None:
    async with build(app) as b:
        await b.report("example.com", record())
    async with new_client() as anonymous:
        assert (await anonymous.get(f"/api/reports{suffix}")).status_code == 401


async def test_no_reports(client: httpx.AsyncClient, user) -> None:
    body = (await client.get("/api/reports")).json()

    assert body == {"total": 0, "page": 1, "per_page": 50, "reports": [], "reporters": []}


async def test_the_list_sums_each_reports_records(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        await b.report(
            "example.com",
            record("192.0.2.1", 10),
            # Aligned by DKIM alone, then by SPF alone: both count as passing.
            record("192.0.2.2", 4, dkim_eval="pass", spf_eval="fail"),
            record("192.0.2.3", 2, dkim_eval="fail", spf_eval="pass"),
            record("192.0.2.4", 1, dkim_eval=None, spf_eval="pass"),
            failing("192.0.2.5", 7),
            record("192.0.2.6", 3, dkim_eval=None, spf_eval=None),
            org="reporter.example",
            p="quarantine",
        )
        # A report without records still has its line.
        await b.report("example.net", org="other.example", begin=DAY + timedelta(days=1), p=None)

    body = (await client.get("/api/reports")).json()

    assert body["total"] == 2
    assert body["reporters"] == ["other.example", "reporter.example"]
    empty, full = body["reports"]
    assert (empty["domain"], empty["records"], empty["messages"], empty["aligned_pass"]) == (
        "example.net",
        0,
        0,
        0,
    )
    assert empty["p"] is None
    assert (full["domain"], full["org_name"], full["p"]) == (
        "example.com",
        "reporter.example",
        "quarantine",
    )
    assert (full["records"], full["messages"], full["aligned_pass"]) == (6, 27, 17)
    assert full["source"].startswith("import:")


async def test_the_list_pages_newest_first(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        for n in range(5):
            await b.report("example.com", record(count=n + 1), begin=DAY + timedelta(days=n))

    first = (await client.get("/api/reports", params={"per_page": 2})).json()
    third = (await client.get("/api/reports", params={"per_page": 2, "page": 3})).json()
    beyond = (await client.get("/api/reports", params={"per_page": 2, "page": 4})).json()

    assert first["total"] == third["total"] == beyond["total"] == 5
    assert [r["messages"] for r in first["reports"]] == [5, 4]
    assert [r["messages"] for r in third["reports"]] == [1]
    assert (third["page"], third["per_page"]) == (3, 2)
    assert beyond["reports"] == []


async def test_reports_on_the_same_day_order_by_id(client, user, app) -> None:
    async with build(app) as b:
        older = await b.report("example.com", record())
        newer = await b.report("example.com", record())

    body = (await client.get("/api/reports")).json()

    assert [r["id"] for r in body["reports"]] == [newer.id, older.id]


@pytest.mark.parametrize(
    "params",
    [{"page": 0}, {"per_page": 0}, {"per_page": 201}, {"page": "x"}],
)
async def test_paging_outside_the_bounds_is_refused(client, user, params: dict) -> None:
    assert (await client.get("/api/reports", params=params)).status_code == 422


async def test_the_list_filters_by_domain_and_reporter(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record(), org="a.example")
        await b.report("example.com", record(), org="b.example")
        await b.report("example.net", record(), org="a.example")

    by_domain = (await client.get("/api/reports", params={"domain": "Example.COM"})).json()
    by_reporter = (await client.get("/api/reports", params={"reporter": "a.example"})).json()
    both = (
        await client.get("/api/reports", params={"domain": "example.net", "reporter": "a.example"})
    ).json()
    none = (await client.get("/api/reports", params={"domain": "example.org"})).json()

    assert by_domain["total"] == 2
    assert {r["domain"] for r in by_domain["reports"]} == {"example.com"}
    assert by_reporter["total"] == 2
    assert {r["org_name"] for r in by_reporter["reports"]} == {"a.example"}
    assert both["total"] == 1
    assert both["reports"][0]["domain"] == "example.net"
    assert (none["total"], none["reports"]) == (0, [])
    # Every reporter stays listed, for switching the filter.
    assert by_domain["reporters"] == none["reporters"] == ["a.example", "b.example"]


async def test_an_empty_filter_filters_nothing(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record())

    body = (await client.get("/api/reports", params={"domain": "", "reporter": ""})).json()

    assert body["total"] == 1


async def test_a_missing_report_is_404(client: httpx.AsyncClient, user) -> None:
    for suffix in ("", "/file", "/xml"):
        response = await client.get(f"/api/reports/999{suffix}")
        assert response.status_code == 404
        assert response.json()["detail"] == "not_found"


async def test_a_report_in_full(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        report = await b.report(
            "example.com",
            record("192.0.2.9", 2),
            record("192.0.2.1", 5, dkim("example.com", selector="s2"), spf("example.net", "fail")),
            record("192.0.2.2", 5, dkim_eval="fail", spf_eval="pass"),
            failing("198.51.100.1", 9, reasons=("forwarded",)),
            org="reporter.example",
            p="reject",
            sp="quarantine",
            np="reject",
            pct=100,
            adkim="s",
            aspf="r",
        )

    body = (await client.get(f"/api/reports/{report.id}")).json()

    assert body["domain"] == "example.com"
    assert (body["p"], body["sp"], body["np"], body["pct"]) == (
        "reject",
        "quarantine",
        "reject",
        100,
    )
    assert (body["adkim"], body["aspf"]) == ("s", "r")
    assert body["file_name"] == f"{report.file_path.rsplit('/', 1)[-1]}"
    assert body["errors"] == []
    # By count, the largest first, then by address.
    assert [(r["source_ip"], r["count"]) for r in body["record_rows"]] == [
        ("198.51.100.1", 9),
        ("192.0.2.1", 5),
        ("192.0.2.2", 5),
        ("192.0.2.9", 2),
    ]
    assert (body["records"], body["messages"], body["aligned_pass"]) == (4, 21, 12)
    forwarded = body["record_rows"][0]
    assert forwarded["reasons"] == [{"type": "forwarded", "comment": None}]
    checks = body["record_rows"][1]["auth_results"]
    assert sorted((c["kind"], c["domain"], c["result"]) for c in checks) == [
        ("dkim", "example.com", "pass"),
        ("spf", "example.net", "fail"),
    ]
    assert next(c for c in checks if c["kind"] == "dkim")["selector"] == "s2"
    assert next(c for c in checks if c["kind"] == "spf")["scope"] == "mfrom"


async def test_the_list_and_the_report_agree(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        report = await b.report(
            "example.com",
            record("192.0.2.1", 3, dkim_eval="softfail", spf_eval="pass"),
            record("192.0.2.2", 4, dkim_eval="none", spf_eval="neutral"),
        )

    listed = (await client.get("/api/reports")).json()["reports"][0]
    full = (await client.get(f"/api/reports/{report.id}")).json()

    for key in ("records", "messages", "aligned_pass"):
        assert listed[key] == full[key]
    assert listed["aligned_pass"] == 3


async def test_the_file_downloads_as_it_arrived(client, user, app, settings) -> None:
    data = zipped(XML)
    report_id = await archived(app, settings.data_dir, "a!example.com!1!2.zip", data)

    response = await client.get(f"/api/reports/{report_id}/file")

    assert response.status_code == 200
    assert response.content == data
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"] == (
        'attachment; filename="a!example.com!1!2.zip"; '
        "filename*=UTF-8''a%21example.com%211%212.zip"
    )


@pytest.mark.parametrize(
    ("name", "fallback", "encoded"),
    [
        ('a"b.xml', "a_b.xml", "a%22b.xml"),
        ("a\\b;c.xml", "a_b;c.xml", "a%5Cb%3Bc.xml"),
        ("ž%.xml", "__.xml", "%C5%BE%25.xml"),
        ("a\r\nX: y.xml", "a__X: y.xml", "a%0D%0AX%3A%20y.xml"),
        ("", "report", ""),
    ],
)
def test_the_file_name_is_escaped_for_the_header(name: str, fallback: str, encoded: str) -> None:
    assert content_disposition(name) == (
        f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"
    )


async def test_files_are_read_and_decompressed_off_the_event_loop(
    client, user, app, settings, monkeypatch
) -> None:
    report_id = await archived(app, settings.data_dir, "zipped.zip", zipped(XML))
    threads: dict[str, int] = {}

    def recording(name, function):
        def call(*args):
            threads[name] = threading.get_ident()
            return function(*args)

        return call

    monkeypatch.setattr(reports, "_read_file", recording("read", reports._read_file))
    monkeypatch.setattr(reports, "open_report", recording("open", reports.open_report))

    assert (await client.get(f"/api/reports/{report_id}/xml")).status_code == 200
    assert set(threads) == {"read", "open"}
    assert threading.get_ident() not in threads.values()


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("plain.xml", XML),
        ("zipped.zip", zipped(XML)),
        ("gzipped.xml.gz", gzip.compress(XML)),
    ],
)
async def test_the_xml_is_decompressed(client, user, app, settings, name: str, data: bytes) -> None:
    report_id = await archived(app, settings.data_dir, name, data)

    response = await client.get(f"/api/reports/{report_id}/xml")

    assert response.status_code == 200
    assert response.content == XML
    assert response.headers["content-type"] == "text/plain; charset=utf-8"


async def test_a_file_gone_from_the_archive_is_404(client, user, app, settings) -> None:
    report_id = await archived(app, settings.data_dir, "gone.xml", XML)
    (settings.data_dir / "reports/example.com/gone.xml").unlink()

    for suffix in ("/file", "/xml"):
        response = await client.get(f"/api/reports/{report_id}{suffix}")
        assert response.status_code == 404
        assert response.json()["detail"] == "file_missing"


@pytest.mark.parametrize("data", [b"not a report", gzip.compress(b"not xml"), b"PK\x03\x04junk"])
async def test_an_unreadable_file_is_422(client, user, app, settings, data: bytes) -> None:
    report_id = await archived(app, settings.data_dir, "broken.xml", data)

    response = await client.get(f"/api/reports/{report_id}/xml")

    assert response.status_code == 422
    assert response.json()["detail"] == "unreadable"
    # The file itself still downloads, for a closer look.
    assert (await client.get(f"/api/reports/{report_id}/file")).content == data


async def test_a_directory_in_place_of_the_file_is_404(client, user, app, settings) -> None:
    async with build(app) as b:
        report = await b.report("example.com", record())
    (settings.data_dir / "reports").mkdir()
    await set_file_path(app, report.id, "reports")

    response = await client.get(f"/api/reports/{report.id}/file")

    assert response.status_code == 404
    assert response.json()["detail"] == "file_missing"


@pytest.mark.parametrize("name", ["copy.db", "keys/old.key", "logs/app.log"])
async def test_no_file_in_the_data_directory_outside_the_archive_is_served(
    client, user, app, settings, name: str
) -> None:
    (settings.data_dir / name).parent.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / name).write_bytes(XML)
    async with build(app) as b:
        report = await b.report("example.com", record())
    await set_file_path(app, report.id, name)

    for suffix in ("/file", "/xml"):
        response = await client.get(f"/api/reports/{report.id}{suffix}")
        assert response.status_code == 404, suffix
        assert response.json()["detail"] == "file_missing"


@pytest.mark.parametrize("escape", ["relative", "absolute", "symlink"])
async def test_no_file_outside_the_data_directory_is_served(
    client, user, app, settings, tmp_path: Path, escape: str
) -> None:
    outside = tmp_path / "outside.xml"
    outside.write_bytes(XML)
    if escape == "relative":
        file_path = "../outside.xml"
    elif escape == "absolute":
        file_path = str(outside)
    else:
        link = settings.data_dir / "reports" / "link.xml"
        link.parent.mkdir()
        link.symlink_to(outside)
        file_path = "reports/link.xml"
    async with build(app) as b:
        report = await b.report("example.com", record())
    await set_file_path(app, report.id, file_path)

    for suffix in ("/file", "/xml"):
        response = await client.get(f"/api/reports/{report.id}{suffix}")
        assert response.status_code == 404, suffix
        assert response.json()["detail"] == "file_missing"
