"""Finding report files in mail messages and on disk, and decompressing them.

Reports arrive zipped, gzipped or as plain XML, and the file name or content type a reporter
gives is not always right, so the format is told from the data's first bytes. Every read is
capped: an attachment or archive member that decompresses past the limit is refused rather than
read into memory, which is what stops a zip bomb.
"""

from __future__ import annotations

import email
import email.policy
import gzip
import io
import logging
import zipfile
import zlib
from collections.abc import Callable, Iterator
from email.message import Message
from pathlib import Path, PurePosixPath
from typing import IO

from dmarc_dashboard.ingest.types import ReportError, ReportFile

logger = logging.getLogger(__name__)

#: The most a single report may decompress to.
MAX_XML_SIZE = 50 * 1024 * 1024
#: The most entries a zipped report may hold; a real one holds one.
MAX_ZIP_MEMBERS = 10
#: The most an archive of reports given to :func:`report_files_in_path` may hold, in entries and
#: in bytes read from it, and the largest file it reads from disk.
MAX_ARCHIVE_MEMBERS = 100_000
MAX_ARCHIVE_SIZE = 2 * 1024 * 1024 * 1024

#: Content types a report attachment is sent under.
REPORT_CONTENT_TYPES = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/xml",
        "text/xml",
        "application/octet-stream",
    }
)
#: File name endings of report files, whatever their content type.
REPORT_SUFFIXES = (".xml", ".xml.gz", ".gz", ".zip")

_ZIP_MAGIC = b"PK\x03\x04"
_GZIP_MAGIC = b"\x1f\x8b"
_BOM = b"\xef\xbb\xbf"
_CHUNK = 64 * 1024
#: The extension given to an attachment that arrived without a file name.
_SUFFIX_FOR_TYPE = {
    "application/zip": ".zip",
    "application/x-zip-compressed": ".zip",
    "application/gzip": ".xml.gz",
    "application/x-gzip": ".xml.gz",
    "application/xml": ".xml",
    "text/xml": ".xml",
}
#: What zipfile, gzip and zlib raise on corrupt, truncated, encrypted or unsupported input.
_ARCHIVE_ERRORS = (
    zipfile.BadZipFile,
    OSError,
    EOFError,
    zlib.error,
    RuntimeError,
    NotImplementedError,
)

#: Called with a file's name and why it could not be read.
ErrorHandler = Callable[[str, ReportError], None]


def open_report(filename: str, data: bytes, *, max_size: int = MAX_XML_SIZE) -> ReportFile:
    """Decompress one report file, told zip, gzip or plain XML apart by its first bytes.

    A zip must hold exactly one ``.xml`` member, or a single member of any name.

    :param filename: the name the file arrived under, kept as it is.
    :param data: the file as it arrived.
    :param max_size: the most the XML may decompress to.
    :raises ReportError: when the data is none of the three, is corrupt, holds the wrong
        members, decompresses past ``max_size``, or does not decompress to XML.
    """
    if data.startswith(_ZIP_MAGIC):
        xml = _unzip(data, max_size)
    elif data.startswith(_GZIP_MAGIC):
        xml = _gunzip(data, max_size)
    elif _looks_like_xml(data):
        if len(data) > max_size:
            raise ReportError(f"larger than {max_size} bytes")
        xml = data
    else:
        raise ReportError("not a zip, gzip or XML file")
    if not _looks_like_xml(xml):
        raise ReportError("does not decompress to XML")
    return ReportFile(filename=filename, data=data, xml=xml)


def report_files_in_message(
    raw: bytes, *, on_error: ErrorHandler | None = None, max_size: int = MAX_XML_SIZE
) -> list[ReportFile]:
    """The report files attached to, or forming the body of, one RFC 5322 message.

    Every leaf part is considered, including those of forwarded messages and of multiparts
    nested in others. A part is a candidate when its content type is one reports are sent under
    or its file name ends like a report file's; candidates that do not open as reports are
    skipped, since a message may carry other attachments alongside a report, and handed to
    ``on_error`` (logged when there is none).

    :param raw: the message as fetched.
    :param on_error: told the name of each candidate that did not open, and why.
    :param max_size: the most each report may decompress to.
    :returns: the reports that opened, in the order they appear; empty when there are none.
    """
    message = email.message_from_bytes(raw, policy=email.policy.default)
    found = []
    candidates = 0
    for part in message.walk():
        if part.is_multipart() or not _is_candidate(part):
            continue
        candidates += 1
        filename = part.get_filename() or f"attachment-{candidates}{_suffix_for(part)}"
        payload = part.get_payload(decode=True)
        try:
            if not payload:
                raise ReportError("empty")
            found.append(open_report(filename, payload, max_size=max_size))
        except ReportError as error:
            if on_error is None:
                logger.info("Skipped %s: %s", filename, error)
            else:
                on_error(filename, error)
    return found


def report_files_in_path(
    path: Path,
    *,
    on_error: ErrorHandler | None = None,
    max_size: int = MAX_XML_SIZE,
    max_archive_size: int = MAX_ARCHIVE_SIZE,
) -> Iterator[ReportFile]:
    """The report files at ``path``: one file, a directory of them, or a zip archive of them.

    A directory is searched recursively, in sorted order, for files with a report file's
    extension, skipping hidden files and directories. A zip is an archive of reports, such as a
    downloaded folder, when it holds more than one file or its one file is itself compressed;
    then each member with a report file's extension is opened as a report, whatever folders it
    is in. A zip whose one file is XML is a zipped report.

    A file that cannot be read does not stop the others: it is passed to ``on_error`` with a
    name that locates it (``archive.zip:DMARC/report.zip`` for an archive member) and yields
    nothing.

    :param path: a file or directory.
    :param on_error: called for each file that is not a readable report; by default each is
        logged as a warning.
    :param max_size: the most each report may decompress to.
    :param max_archive_size: the largest file read from disk, and the most read from all the
        members of one archive together.
    """
    report_error = on_error or _log_error
    if path.is_dir():
        for file in sorted(path.rglob("*")):
            relative = file.relative_to(path)
            if file.is_file() and _has_report_suffix(file.name) and not _is_hidden(relative):
                yield from _files_in_file(file, report_error, max_size, max_archive_size)
    else:
        yield from _files_in_file(path, report_error, max_size, max_archive_size)


def _files_in_file(
    path: Path, report_error: ErrorHandler, max_size: int, max_archive_size: int
) -> Iterator[ReportFile]:
    """The reports in one file on disk: the file itself, or the members of an archive."""
    try:
        if path.stat().st_size > max_archive_size:
            raise ReportError(f"larger than {max_archive_size} bytes")
        data = path.read_bytes()
        if data.startswith(_ZIP_MAGIC) and _is_archive(data):
            yield from _files_in_archive(path, data, report_error, max_size, max_archive_size)
            return
        yield open_report(path.name, data, max_size=max_size)
    except OSError as error:
        report_error(str(path), ReportError(error.strerror or str(error)))
    except ReportError as error:
        report_error(str(path), error)


def _is_archive(data: bytes) -> bool:
    """Whether a zip holds report files rather than being one zipped report.

    A corrupt zip is not an archive, so it reaches :func:`open_report`, which says why.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = _archive_members(archive)
    except _ARCHIVE_ERRORS:
        return False
    if len(members) != 1:
        return len(members) > 1
    return members[0].filename.lower().endswith((".gz", ".zip"))


def _files_in_archive(
    path: Path, data: bytes, report_error: ErrorHandler, max_size: int, max_archive_size: int
) -> Iterator[ReportFile]:
    """Open each report-like member of an archive, within the archive's limits."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if len(archive.infolist()) > MAX_ARCHIVE_MEMBERS:
            raise ReportError(f"more than {MAX_ARCHIVE_MEMBERS} entries")
        total = 0
        for member in _archive_members(archive):
            if not _has_report_suffix(member.filename):
                continue
            name = f"{path}:{member.filename}"
            remaining = max_archive_size - total
            try:
                with archive.open(member) as stream:
                    content = _read_capped(stream, min(max_size, remaining))
            except ReportError as error:
                if remaining < max_size:
                    raise ReportError(f"more than {max_archive_size} bytes in all") from error
                report_error(name, error)
                continue
            except _ARCHIVE_ERRORS as error:
                report_error(name, ReportError(f"corrupt archive member: {error}"))
                continue
            total += len(content)
            try:
                yield open_report(PurePosixPath(member.filename).name, content, max_size=max_size)
            except ReportError as error:
                report_error(name, error)


def _archive_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """An archive's files, without directories and hidden entries such as ``__MACOSX/``."""
    return [
        member
        for member in archive.infolist()
        if not member.is_dir() and not _is_hidden(PurePosixPath(member.filename))
    ]


def _unzip(data: bytes, max_size: int) -> bytes:
    """The XML member of a zipped report."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_MEMBERS:
                raise ReportError(f"zip holds more than {MAX_ZIP_MEMBERS} entries")
            files = _archive_members(archive)
            xml_files = [entry for entry in files if entry.filename.lower().endswith(".xml")]
            if len(xml_files) == 1:
                member = xml_files[0]
            elif len(files) == 1:
                member = files[0]
            else:
                raise ReportError(f"zip holds {len(xml_files)} XML files among {len(files)}")
            with archive.open(member) as stream:
                return _read_capped(stream, max_size)
    except _ARCHIVE_ERRORS as error:
        raise ReportError(f"corrupt zip: {error}") from error


def _gunzip(data: bytes, max_size: int) -> bytes:
    """The content of a gzipped report."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            return _read_capped(stream, max_size)
    except _ARCHIVE_ERRORS as error:
        raise ReportError(f"corrupt gzip: {error}") from error


def _read_capped(stream: IO[bytes], limit: int) -> bytes:
    """Read ``stream`` to its end in chunks, refusing it once it passes ``limit`` bytes."""
    chunks = []
    total = 0
    while chunk := stream.read(_CHUNK):
        total += len(chunk)
        if total > limit:
            raise ReportError(f"larger than {limit} bytes decompressed")
        chunks.append(chunk)
    return b"".join(chunks)


def _looks_like_xml(data: bytes) -> bool:
    """Whether ``data`` starts with ``<`` after an optional UTF-8 byte order mark and whitespace."""
    if data.startswith(_BOM):
        data = data[len(_BOM) :]
    return data.lstrip()[:1] == b"<"


def _is_candidate(part: Message) -> bool:
    """Whether a message part may hold a report, by its content type or file name."""
    filename = part.get_filename()
    return part.get_content_type() in REPORT_CONTENT_TYPES or (
        filename is not None and _has_report_suffix(filename)
    )


def _suffix_for(part: Message) -> str:
    """A file extension for a part that came without a name, from its content type."""
    return _SUFFIX_FOR_TYPE.get(part.get_content_type(), ".bin")


def _has_report_suffix(name: str) -> bool:
    """Whether a file name ends like a report file's."""
    return name.lower().endswith(REPORT_SUFFIXES)


def _is_hidden(path: PurePosixPath | Path) -> bool:
    """Whether any component of a relative path is hidden (``.name``) or macOS's ``__MACOSX``."""
    return any(part.startswith(".") or part == "__MACOSX" for part in path.parts)


def _log_error(name: str, error: ReportError) -> None:
    """The default for ``on_error``: log the file and the reason as a warning."""
    logger.warning("Skipped %s: %s", name, error)
