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
