# Changelog

## Unreleased

### Added

- Fetching DMARC aggregate reports from an IMAP mailbox on a schedule, in a companion container,
  and importing report files, folders and zip archives from the command line.
- An archive of every report as it arrived, per domain and year, and a command that rebuilds the
  database from it.
- The analysis: totals, pass rates and dispositions per domain and per day, policy history,
  unaligned senders, authentication errors, failing ranges by country and network, a sender
  inventory with advice, forwarding, enforcement readiness, reporter coverage, DKIM selectors and
  subdomain traffic.
- Daily checks of each domain's DMARC, SPF and DKIM records, MX, MTA-STS and TLS-RPT.
- Alerts, kept while their conditions hold and notified once through Apprise.
- A browser-based first-run setup and settings page for the account, the mailbox and alerts.
- Ignoring a domain: its reports are still kept, but it leaves the overview, the DNS checks and
  the alerts.
- A saved secret the key file cannot decrypt, after `data/secret.key` is lost or replaced, reads
  as unset and the settings page asks for it again.
- Limits on what one report may hold, 10 MiB of XML and 20,000 records, past which it is
  refused, and on one message: 50 attachments that may be reports and 20 MiB of XML in all.
- A report whose domain cannot be a domain name is refused; long reporter names and domains are
  shortened in the archive's file names.
- When the after-fetch action fails, every message of that round it was not applied to says so
  on the fetcher page, to be handled by hand.
- The one-off commands (`import`, `reparse`, `fetch`, `dns-check`) log to `data/logs/cli.log`,
  apart from the web application's and the fetcher's logs.
- A DNS check whose lookups fail keeps showing what the last successful check found, and says
  when that was.
