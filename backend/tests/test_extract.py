"""Finding and decompressing report files in mail messages, files, directories and archives."""

import gzip
import io
import logging
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

from dmarc_dashboard.ingest import extract
from dmarc_dashboard.ingest.extract import (
    open_report,
    report_files_in_message,
    report_files_in_path,
)
from dmarc_dashboard.ingest.types import ReportError, ReportFile

XML = (Path(__file__).parent / "fixtures" / "reports" / "ses.xml").read_bytes()
#: A report padded with whitespace, so it compresses to a small fraction of its size.
PADDED = XML.replace(b"<feedback>", b"<feedback>" + b" " * 100_000)


def gz(data: bytes) -> bytes:
    """``data`` gzipped."""
    return gzip.compress(data)


def zipped(members: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """A zip holding ``members``; a name ending in ``/`` is a directory entry."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class Errors:
    """An ``on_error`` handler that keeps what it was given."""

    def __init__(self) -> None:
        """Start with no errors."""
        self.seen: list[tuple[str, str]] = []

    def __call__(self, name: str, error: ReportError) -> None:
        """Record one failure."""
        self.seen.append((name, str(error)))


# open_report


@pytest.mark.parametrize(
    ("data", "name"),
    [
        (XML, "plain"),
        (gz(XML), "gzip"),
        (zipped({"report.xml": XML}), "zip"),
        (zipped({"report": XML}), "zip with one member of any name"),
        (zipped({"d/": b"", "README.txt": b"hi", "d/report.XML": XML}), "zip with one xml"),
        (zipped({"report.xml": XML, "__MACOSX/._report.xml": b"\0\5"}), "zip with macOS extras"),
    ],
)
def test_reports_open_whatever_their_format(data: bytes, name: str) -> None:
    assert open_report("name.ext", data) == ReportFile("name.ext", data, XML)


def test_plain_xml_is_kept_as_it_came() -> None:
    data = b"\xef\xbb\xbf \n" + XML

    assert open_report("r.xml", data).xml == data


def test_the_format_comes_from_the_bytes_not_the_name() -> None:
    opened = open_report("report.zip", gz(XML))

    assert (opened.filename, opened.xml) == ("report.zip", XML)


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"%PDF-1.7", "not a zip, gzip or XML file"),
        (b"", "not a zip, gzip or XML file"),
        (b"PK\x03\x04 truncated", "corrupt zip"),
        (gz(XML)[:20], "corrupt gzip"),
        (gz(b"plain text"), "does not decompress to XML"),
        (zipped({"a.xml": XML, "b.xml": XML}), "zip holds 2 XML files among 2"),
        (zipped({"a.txt": XML, "b.txt": XML}), "zip holds 0 XML files among 2"),
        (zipped({"empty/": b""}), "zip holds 0 XML files among 0"),
        (zipped({f"{n}.txt": b"" for n in range(10)} | {"r.xml": XML}), "more than 10 entries"),
    ],
)
def test_files_that_are_not_reports(data: bytes, reason: str) -> None:
    with pytest.raises(ReportError, match=reason):
        open_report("x", data)


def test_a_zip_with_ten_entries_is_allowed() -> None:
    data = zipped({f"{n}.txt": b"" for n in range(9)} | {"r.xml": XML})

    assert open_report("x", data).xml == XML


@pytest.mark.parametrize("pack", [gz, lambda data: zipped({"r.xml": data}), lambda data: data])
def test_reports_past_the_size_cap_are_refused(pack) -> None:
    with pytest.raises(ReportError, match=f"larger than {len(PADDED) - 1} bytes"):
        open_report("bomb", pack(PADDED), max_size=len(PADDED) - 1)

    assert open_report("fits", pack(PADDED), max_size=len(PADDED)).xml == PADDED


def test_a_zip_bomb_is_refused_without_being_inflated() -> None:
    bomb = zipped({"r.xml": b"<" + b"\0" * (200 * 1024 * 1024)})

    assert len(bomb) < 1024 * 1024
    with pytest.raises(ReportError, match="larger than 1048576 bytes"):
        open_report("bomb.zip", bomb, max_size=1024 * 1024)


# report_files_in_message


def message(subject: str = "Report domain: example.com") -> EmailMessage:
    """A message with a text body and nothing attached."""
    built = EmailMessage()
    built["From"] = "noreply-dmarc@example.net"
    built["To"] = "dmarc@example.com"
    built["Subject"] = subject
    built.set_content("Please find the report attached.")
    return built


def test_attachments_of_every_report_type() -> None:
    msg = message()
    msg.add_attachment(zipped({"r.xml": XML}), "application", "zip", filename="a.zip")
    msg.add_attachment(gz(XML), "application", "gzip", filename="b.xml.gz")
    msg.add_attachment(XML, "text", "xml", filename="c.xml")
    msg.add_attachment(gz(XML), "application", "octet-stream")
    msg.add_attachment(b"\x89PNG\r\n", "image", "png", filename="logo.png")

    found = report_files_in_message(msg.as_bytes())

    assert [(file.filename, file.xml) for file in found] == [
        ("a.zip", XML),
        ("b.xml.gz", XML),
        ("c.xml", XML),
        ("attachment-4.bin", XML),
    ]


def test_a_part_with_a_report_name_counts_whatever_its_type() -> None:
    msg = message()
    msg.add_attachment(gz(XML), "image", "jpeg", filename="report.XML.GZ")

    assert [file.filename for file in report_files_in_message(msg.as_bytes())] == ["report.XML.GZ"]


def test_a_report_sent_as_the_whole_message_body() -> None:
    msg = EmailMessage()
    msg["Subject"] = "Report domain: example.com"
    msg.set_content(gz(XML), "application", "gzip")

    (found,) = report_files_in_message(msg.as_bytes())

    assert (found.filename, found.xml) == ("attachment-1.xml.gz", XML)


def test_reports_in_forwarded_and_nested_messages() -> None:
    inner = message("Fwd me")
    inner.add_attachment(zipped({"r.xml": XML}), "application", "zip", filename="inner.zip")
    outer = message("Forwarded")
    outer.add_attachment(inner)
    alternative = EmailMessage()
    alternative.make_alternative()
    mixed = EmailMessage()
    mixed.set_content("text")
    mixed.add_attachment(XML, "application", "xml", filename="deep.xml")
    alternative.attach(mixed)
    outer.add_attachment(alternative)

    found = report_files_in_message(outer.as_bytes())

    assert [file.filename for file in found] == ["inner.zip", "deep.xml"]


def test_candidates_that_do_not_open_are_skipped_and_logged(caplog) -> None:
    msg = message()
    msg.add_attachment(b"PK\x03\x04 junk", "application", "zip", filename="broken.zip")
    msg.add_attachment(b"", "application", "gzip", filename="empty.gz")
    msg.add_attachment(gz(XML), "application", "gzip", filename="good.xml.gz")

    with caplog.at_level(logging.INFO, logger=extract.__name__):
        found = report_files_in_message(msg.as_bytes())

    assert [file.filename for file in found] == ["good.xml.gz"]
    assert "Skipped broken.zip: corrupt zip" in caplog.text
    assert "Skipped empty.gz: empty" in caplog.text


def test_a_message_without_reports() -> None:
    assert report_files_in_message(message().as_bytes()) == []


def test_the_size_cap_applies_to_attachments() -> None:
    msg = message()
    msg.add_attachment(gz(PADDED), "application", "gzip", filename="big.xml.gz")

    assert report_files_in_message(msg.as_bytes(), max_size=1000) == []


def test_a_messages_reports_stop_at_their_total_size() -> None:
    msg = message()
    for name in ("one", "two", "three", "four"):
        msg.add_attachment(gz(XML), "application", "gzip", filename=f"{name}.xml.gz")
    errors = Errors()

    found = report_files_in_message(
        msg.as_bytes(), on_error=errors, max_size=len(XML) + 1, max_total=2 * len(XML) + 10
    )

    assert [file.filename for file in found] == ["one.xml.gz", "two.xml.gz"]
    reason = f"not opened: the message's reports decompress to more than {2 * len(XML) + 10} bytes"
    assert [name for name, _ in errors.seen] == ["three.xml.gz", "four.xml.gz"]
    assert all(text.startswith(reason) for _, text in errors.seen)


def test_a_report_past_its_own_cap_does_not_use_up_the_messages() -> None:
    msg = message()
    msg.add_attachment(gz(PADDED), "application", "gzip", filename="big.xml.gz")
    msg.add_attachment(gz(XML), "application", "gzip", filename="small.xml.gz")
    errors = Errors()

    found = report_files_in_message(
        msg.as_bytes(), on_error=errors, max_size=len(XML) + 1, max_total=10 * len(XML)
    )

    assert [file.filename for file in found] == ["small.xml.gz"]
    assert errors.seen == [("big.xml.gz", f"larger than {len(XML) + 1} bytes decompressed")]


def test_plain_xml_counts_toward_the_messages_total() -> None:
    msg = message()
    msg.add_attachment(XML, "text", "xml", filename="one.xml")
    msg.add_attachment(XML, "text", "xml", filename="two.xml")
    errors = Errors()

    found = report_files_in_message(msg.as_bytes(), on_error=errors, max_total=len(XML) + 1)

    assert [file.filename for file in found] == ["one.xml"]
    assert [name for name, _ in errors.seen] == ["two.xml"]
    assert "together" in errors.seen[0][1]


def test_a_message_opens_at_most_its_number_of_candidates() -> None:
    msg = message()
    for index in range(4):
        msg.add_attachment(gz(XML), "application", "gzip", filename=f"r{index}.xml.gz")
    errors = Errors()

    found = report_files_in_message(msg.as_bytes(), on_error=errors, max_candidates=2)

    assert [file.filename for file in found] == ["r0.xml.gz", "r1.xml.gz"]
    assert errors.seen == [
        (
            f"r{index}.xml.gz",
            "not opened: the message has more than 2 attachments that may be reports",
        )
        for index in (2, 3)
    ]


def test_the_message_limits_hold_by_default() -> None:
    assert extract.MAX_MESSAGE_XML_SIZE == 2 * extract.MAX_XML_SIZE
    assert extract.MAX_MESSAGE_CANDIDATES == 50
    msg = message()
    for index in range(51):
        msg.add_attachment(XML, "text", "xml", filename=f"r{index}.xml")
    errors = Errors()

    found = report_files_in_message(msg.as_bytes(), on_error=errors)

    assert len(found) == 50
    assert [name for name, _ in errors.seen] == ["r50.xml"]


#: The header of a message whose own Content-Type the modern policy cannot parse at all.
UNPARSABLE_TYPE = 'application/octet-stream; filename*(") x"\'0;1*'
#: A Content-Disposition the modern policy parses lazily, raising when its file name is read.
POISON_DISPOSITION = "attachment; filename*=\"'"


def raw_message(content_type: str, disposition: str, payload: bytes) -> bytes:
    """A one-part message with these headers and a base64 payload, built by hand."""
    import base64

    return (
        (
            f"From: a@example.net\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
            f"Content-Type: {content_type}\r\nContent-Disposition: {disposition}\r\n"
            f"Content-Transfer-Encoding: base64\r\n\r\n"
        ).encode()
        + base64.encodebytes(payload)
        + b"--B--\r\n"
    )


@pytest.mark.parametrize(
    ("content_type", "disposition"),
    [
        ("application/gzip", POISON_DISPOSITION),
        (UNPARSABLE_TYPE, "attachment"),
    ],
)
def test_a_report_beside_a_header_the_modern_policy_trips_over_is_still_read(
    content_type: str, disposition: str
) -> None:
    errors = Errors()

    (found,) = report_files_in_message(
        raw_message(content_type, disposition, gz(XML)), on_error=errors
    )

    assert found.xml == XML
    assert errors.seen == []


class Unreadable(Exception):
    """What a stand-in email package raises."""


def test_a_part_neither_policy_can_read_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    from email.message import Message

    real = Message.get_payload

    def broken(self, i=None, decode=False):
        """Fail to decode, as a malformed body would."""
        if decode:
            raise Unreadable("bad body")
        return real(self, i, decode)

    monkeypatch.setattr(Message, "get_payload", broken)
    errors = Errors()

    assert (
        report_files_in_message(raw_message("application/gzip", "x", gz(XML)), on_error=errors)
        == []
    )
    assert errors.seen == [("part 2", "unreadable part: Unreadable: bad body")]


def test_a_message_neither_policy_can_take_apart_is_skipped(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    def broken(raw: bytes, policy):
        """Fail whatever the policy."""
        raise Unreadable()

    monkeypatch.setattr(extract.email, "message_from_bytes", broken)

    with caplog.at_level(logging.INFO, logger=extract.__name__):
        assert report_files_in_message(b"Subject: s\r\n\r\n") == []
    assert "Skipped message: unreadable message: Unreadable" in caplog.text


def test_what_the_modern_policy_read_stands_when_the_legacy_one_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import email as email_package

    real = email_package.message_from_bytes

    def legacy_fails(raw: bytes, policy):
        """Parse by the modern policy only."""
        if policy is email_package.policy.compat32:
            raise Unreadable()
        return real(raw, policy=policy)

    monkeypatch.setattr(extract.email, "message_from_bytes", legacy_fails)
    errors = Errors()

    found = report_files_in_message(
        raw_message("application/gzip", POISON_DISPOSITION, gz(XML)), on_error=errors
    )

    assert found == []
    assert errors.seen == [("part 2", "unreadable part: IndexError: list index out of range")]


# report_files_in_path


def test_a_single_file(tmp_path: Path) -> None:
    (tmp_path / "r.xml.gz").write_bytes(gz(XML))

    (found,) = report_files_in_path(tmp_path / "r.xml.gz")

    assert (found.filename, found.xml) == ("r.xml.gz", XML)


def test_a_directory_is_searched_in_order_and_failures_are_reported(tmp_path: Path) -> None:
    (tmp_path / "b" / "deep").mkdir(parents=True)
    (tmp_path / ".hidden").mkdir()
    (tmp_path / "b" / "deep" / "2.zip").write_bytes(zipped({"r.xml": XML}))
    (tmp_path / "a.xml").write_bytes(XML)
    (tmp_path / "c.GZ").write_bytes(gz(XML))
    (tmp_path / "d.gz").write_bytes(b"not gzip")
    (tmp_path / "notes.txt").write_bytes(XML)
    (tmp_path / ".r.xml").write_bytes(XML)
    (tmp_path / ".hidden" / "r.xml").write_bytes(XML)
    errors = Errors()

    found = list(report_files_in_path(tmp_path, on_error=errors))

    assert [file.filename for file in found] == ["a.xml", "2.zip", "c.GZ"]
    assert errors.seen == [(str(tmp_path / "d.gz"), "not a zip, gzip or XML file")]


def test_an_archive_of_reports(tmp_path: Path) -> None:
    archive = tmp_path / "drive-download.zip"
    archive.write_bytes(
        zipped(
            {
                "DMARC/": b"",
                "DMARC/a!example.com!1!2.zip": zipped({"r.xml": XML}),
                "DMARC/b.xml.gz": gz(XML),
                "DMARC/nested/c.xml": XML,
                "DMARC/readme.txt": b"hello",
                "__MACOSX/DMARC/._b.xml.gz": b"\0\5\26\7",
                "DMARC/broken.gz": b"\x1f\x8b junk",
            }
        )
    )
    errors = Errors()

    found = list(report_files_in_path(archive, on_error=errors))

    assert [(file.filename, file.xml) for file in found] == [
        ("a!example.com!1!2.zip", XML),
        ("b.xml.gz", XML),
        ("c.xml", XML),
    ]
    ((name, reason),) = errors.seen
    assert (name, reason.startswith("corrupt gzip:")) == (f"{archive}:DMARC/broken.gz", True)


def test_a_zip_whose_one_member_is_compressed_is_an_archive(tmp_path: Path) -> None:
    (tmp_path / "one.zip").write_bytes(zipped({"DMARC/r.xml.gz": gz(XML)}))

    assert [file.filename for file in report_files_in_path(tmp_path / "one.zip")] == ["r.xml.gz"]


def test_a_zip_whose_one_member_is_xml_is_a_report(tmp_path: Path) -> None:
    data = zipped({"r.xml": XML})
    (tmp_path / "google.com!example.com!1!2.zip").write_bytes(data)

    assert list(report_files_in_path(tmp_path / "google.com!example.com!1!2.zip")) == [
        ReportFile("google.com!example.com!1!2.zip", data, XML)
    ]


def test_a_member_past_the_size_cap_is_reported_and_the_rest_read(tmp_path: Path) -> None:
    (tmp_path / "a.zip").write_bytes(zipped({"big.xml": PADDED, "small.xml": XML}))
    errors = Errors()

    found = list(report_files_in_path(tmp_path / "a.zip", on_error=errors, max_size=10_000))

    assert [file.filename for file in found] == ["small.xml"]
    assert errors.seen == [
        (f"{tmp_path / 'a.zip'}:big.xml", "larger than 10000 bytes decompressed")
    ]


def test_an_archive_stops_at_its_total_size(tmp_path: Path) -> None:
    path = tmp_path / "a.zip"
    path.write_bytes(zipped({"1.xml": PADDED, "2.xml": PADDED, "3.xml": PADDED}))
    errors = Errors()
    limit = 2 * len(PADDED) + 10

    found = list(report_files_in_path(path, on_error=errors, max_archive_size=limit))

    assert [file.filename for file in found] == ["1.xml", "2.xml"]
    assert errors.seen == [(str(path), f"more than {limit} bytes in all")]


def test_a_member_with_a_bad_checksum_is_reported(tmp_path: Path) -> None:
    data = zipped({"a.xml": XML, "b.xml": XML}, zipfile.ZIP_STORED)
    path = tmp_path / "a.zip"
    path.write_bytes(data.replace(b"Example SES", b"Example SEZ", 1))
    errors = Errors()

    found = list(report_files_in_path(path, on_error=errors))

    assert [file.filename for file in found] == ["b.xml"]
    assert errors.seen == [(f"{path}:a.xml", "corrupt archive member: Bad CRC-32 for file 'a.xml'")]


def test_an_archive_with_too_many_entries(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(extract, "MAX_ARCHIVE_MEMBERS", 2)
    path = tmp_path / "a.zip"
    path.write_bytes(zipped({"1.xml": XML, "2.xml": XML, "3.xml": XML}))
    errors = Errors()

    assert list(report_files_in_path(path, on_error=errors)) == []
    assert errors.seen == [(str(path), "more than 2 entries")]


@pytest.mark.parametrize(
    ("content", "reason"),
    [(b"PK\x03\x04 junk", "corrupt zip"), (XML, "larger than 100 bytes")],
)
def test_files_that_cannot_be_read(tmp_path: Path, content: bytes, reason: str) -> None:
    path = tmp_path / "r.zip"
    path.write_bytes(content)
    errors = Errors()

    assert list(report_files_in_path(path, on_error=errors, max_archive_size=100)) == []
    ((name, message_),) = errors.seen
    assert (name, message_.startswith(reason)) == (str(path), True)


def test_a_missing_path_is_reported_and_logged_by_default(tmp_path: Path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger=extract.__name__):
        assert list(report_files_in_path(tmp_path / "missing.zip")) == []

    assert f"Skipped {tmp_path / 'missing.zip'}: No such file or directory" in caplog.text


def test_candidates_that_do_not_open_are_handed_to_the_error_handler(caplog) -> None:
    msg = message()
    msg.add_attachment(b"", "application", "gzip", filename="empty.gz")
    msg.add_attachment(b"\x1f\x8b broken", "application", "gzip", filename="broken.xml.gz")
    msg.add_attachment(gz(XML), "application", "gzip", filename="good.xml.gz")
    skipped: list[tuple[str, str]] = []

    found = report_files_in_message(
        msg.as_bytes(), on_error=lambda name, problem: skipped.append((name, str(problem)))
    )

    assert [file.filename for file in found] == ["good.xml.gz"]
    assert [name for name, _ in skipped] == ["empty.gz", "broken.xml.gz"]
    assert skipped[0][1] == "empty"
    assert "Skipped" not in caplog.text
