"""The sender inventory: grouping records into senders, their figures and the advice."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, dkim, failing, identify, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope
from dmarc_dashboard.analysis.inventory import DkimSignature, sender_inventory


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


async def build_senders(db: AsyncSession) -> Builder:
    """One sender for each piece of advice."""
    build = Builder(db)
    await build.ip("203.0.113.10", country="FR", asn=64496, ptr="mta.esp.example.net")
    await build.ip("203.0.113.20", ptr="out.esp2.example.net")
    await build.ip("203.0.113.30", ptr="a.esp3.example.net")
    await build.ip("198.51.100.40", ptr="mx.old.example.net", country="DE")
    await build.label("ip:192.0.2.60", name="Office printer", legitimate=True)
    await build.label("ip:192.0.2.70", legitimate=True)
    await build.label("mx.old.example.net", legitimate=False)
    await build.label("ip:192.0.2.90", legitimate=False)
    await build.ip("203.0.113.40", ptr="c.esp4.example.net")
    await build.report(
        "example.com",
        record(
            "203.0.113.10",
            8,
            dkim("example.com", selector="brevo1"),
            dkim("example.com", selector="brevo1"),
            spf("sender-sib.example.net"),
            spf_eval="fail",
            envelope_from="sender-sib.example.net",
        ),
        record(
            "203.0.113.10",
            2,
            dkim("example.com", "fail", selector="brevo1"),
            dkim("", "pass"),
            spf("sender-sib.example.net"),
            spf_eval="fail",
            envelope_from="sender-sib.example.net",
        ),
        failing("203.0.113.20", 5, dkim("esp2.example.net"), spf("esp2.example.net")),
        record(
            "203.0.113.30",
            1,
            dkim("example.com", selector=None),
            spf("bounce.esp3.example.net"),
            spf_eval="fail",
        ),
        failing("192.0.2.50", 4),
        record("192.0.2.60", 3, spf("example.com"), dkim_eval="fail"),
        failing("192.0.2.60", 1),
        failing("192.0.2.70", 6),
        record("198.51.100.40", 2, dkim("example.com"), spf("example.com")),
        failing("192.0.2.90", 1),
        record(
            "203.0.113.40",
            1,
            dkim("example.com", selector="s4"),
            spf("esp4.example.net", "fail"),
            spf_eval="fail",
        ),
    )
    await build.report(
        "example.net",
        record(
            "203.0.113.10",
            7,
            dkim("example.net", selector="brevo1"),
            spf("example.net"),
            header_from="example.net",
            envelope_from="example.net",
        ),
        begin=DAY + timedelta(days=1),
    )
    return build


def by_key(senders: list) -> dict:
    """The summaries by sender key."""
    return {sender.key: sender for sender in senders}


async def test_empty_database(db: AsyncSession) -> None:
    assert await sender_inventory(db, identify=identify) == []


async def test_senders_are_grouped_and_ordered(db: AsyncSession) -> None:
    await build_senders(db)

    senders = await sender_inventory(db, identify=identify)

    assert [(s.key, s.messages) for s in senders] == [
        ("mta.esp.example.net", 17),
        ("ip:192.0.2.70", 6),
        ("out.esp2.example.net", 5),
        ("ip:192.0.2.50", 4),
        ("ip:192.0.2.60", 4),
        ("mx.old.example.net", 2),
        ("a.esp3.example.net", 1),
        ("c.esp4.example.net", 1),
        ("ip:192.0.2.90", 1),
    ]
    asdict(senders[0])


async def test_sender_figures(db: AsyncSession) -> None:
    await build_senders(db)

    esp = by_key(await sender_inventory(db, identify=identify))["mta.esp.example.net"]

    assert (esp.name, esp.guessed_name, esp.kind, esp.via) == (
        "mta.esp.example.net",
        "mta.esp.example.net",
        "esp",
        "ptr",
    )
    assert (esp.label_name, esp.legitimate) == (None, None)
    assert (esp.aligned_pass, esp.pass_rate) == (17, 1.0)
    assert (esp.dkim_aligned, esp.dkim_authenticated) == (17, 15)
    assert (esp.spf_aligned, esp.spf_authenticated) == (7, 17)
    assert esp.unauthenticated == 0
    assert esp.dkim_signatures == [
        DkimSignature("example.com", "brevo1", 10, 8),
        DkimSignature("example.net", "brevo1", 7, 7),
    ]
    assert esp.spf_domains == ["sender-sib.example.net", "example.net"]
    assert esp.envelope_domains == ["sender-sib.example.net", "example.net"]
    assert esp.header_from_domains == ["example.com", "example.net"]
    assert esp.domains == ["example.com", "example.net"]
    assert (esp.countries, esp.asns, esp.sources) == (["FR"], [64496], 1)
    assert esp.first_seen == DAY
    assert esp.last_seen == DAY + timedelta(days=2, seconds=-1)


async def test_labels_rename_and_judge(db: AsyncSession) -> None:
    await build_senders(db)

    senders = by_key(await sender_inventory(db, identify=identify))

    printer = senders["ip:192.0.2.60"]
    assert (printer.name, printer.guessed_name, printer.label_name) == (
        "Office printer",
        "192.0.2.60",
        "Office printer",
    )
    assert printer.legitimate is True
    assert printer.pass_rate == 0.75
    assert senders["mx.old.example.net"].legitimate is False


@pytest.mark.parametrize(
    ("key", "advice"),
    [
        (
            "mta.esp.example.net",
            [
                (
                    "dkim_only",
                    "DKIM passes and aligns for selector brevo1 but SPF authenticates"
                    " sender-sib.example.net, so alignment rests on DKIM alone",
                )
            ],
        ),
        (
            "a.esp3.example.net",
            [
                (
                    "dkim_only",
                    "DKIM passes and aligns for selector an unnamed selector but SPF"
                    " authenticates bounce.esp3.example.net, so alignment rests on DKIM alone",
                )
            ],
        ),
        (
            "out.esp2.example.net",
            [
                (
                    "not_aligned",
                    "Authenticates as esp2.example.net but neither SPF nor DKIM aligns with"
                    " example.com: add a DKIM key for d=example.com at this provider or a custom"
                    " return-path",
                )
            ],
        ),
        (
            "ip:192.0.2.50",
            [
                (
                    "likely_spoofing",
                    "Fails both checks and is not marked legitimate: likely spoofing",
                )
            ],
        ),
        (
            "ip:192.0.2.60",
            [
                (
                    "spf_only",
                    "SPF aligns but no DKIM signature aligns with example.com, so forwarded mail"
                    " fails DMARC: sign with a DKIM key for d=example.com",
                ),
                (
                    "legitimate_failing",
                    "Marked legitimate but 1 of 4 messages failed DMARC for example.com",
                ),
            ],
        ),
        (
            "ip:192.0.2.70",
            [
                (
                    "legitimate_failing",
                    "Marked legitimate but 6 of 6 messages failed DMARC for example.com",
                )
            ],
        ),
        ("c.esp4.example.net", []),
        (
            "ip:192.0.2.90",
            [
                (
                    "likely_spoofing",
                    "Fails both checks and is not marked legitimate: likely spoofing",
                )
            ],
        ),
        (
            "mx.old.example.net",
            [
                (
                    "not_legitimate_passing",
                    "Marked not legitimate but 2 messages passed DMARC for example.com: remove"
                    " its DKIM key or SPF include from example.com's DNS",
                )
            ],
        ),
    ],
)
async def test_advice(db: AsyncSession, key: str, advice: list[tuple[str, str]]) -> None:
    await build_senders(db)

    sender = by_key(await sender_inventory(db, identify=identify))[key]

    assert [(item.code, item.message) for item in sender.advice] == advice


async def test_advice_params(db: AsyncSession) -> None:
    await build_senders(db)

    senders = by_key(await sender_inventory(db, identify=identify))

    assert senders["mta.esp.example.net"].advice[0].params == {
        "domain": "example.com",
        "selectors": ["brevo1"],
        "spf_domains": ["sender-sib.example.net"],
    }
    assert senders["out.esp2.example.net"].advice[0].params == {
        "domain": "example.com",
        "auth_domains": ["esp2.example.net"],
    }


async def test_unaligned_advice_names_domains_a_strict_receiver_failed(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report(
        "example.com",
        failing("192.0.2.1", 1, dkim("mail.example.com")),
        failing("192.0.2.2", 1, spf("", "pass")),
        adkim="s",
    )

    senders = by_key(await sender_inventory(db, identify=identify))

    assert senders["mail.example.com"].advice[0].params["auth_domains"] == ["mail.example.com"]
    assert (
        senders["ip:192.0.2.2"]
        .advice[0]
        .message.startswith("Authenticates as an unnamed domain but")
    )


async def test_records_without_messages_have_no_rate(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", record("192.0.2.1", 0))

    (sender,) = await sender_inventory(db, identify=identify)

    assert sender.pass_rate is None


async def test_scope(db: AsyncSession) -> None:
    await build_senders(db)

    senders = await sender_inventory(db, Scope(since=DAY + timedelta(days=1)), identify=identify)

    assert [(s.key, s.messages) for s in senders] == [("mta.esp.example.net", 7)]


async def test_default_identification(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", record("192.0.2.1", 1))

    (sender,) = await sender_inventory(db)

    assert sender.messages == 1
    assert sender.key
