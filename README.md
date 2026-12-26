# DMARC Dashboard

[![CI](https://github.com/jmerhar/dmarc-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/jmerhar/dmarc-dashboard/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/jmerhar/dmarc-dashboard/graph/badge.svg)](https://codecov.io/gh/jmerhar/dmarc-dashboard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Fetches DMARC aggregate reports from a mailbox, archives them per domain, and shows what they say:
who sends mail as your domains, what passes and what fails, whether your policy can be tightened,
and what needs fixing. It checks your published DNS records every day and sends an alert when
something is wrong or looks suspicious.

It runs as two containers from one image: the web application, and a fetcher that reads the
mailbox on a schedule. Everything else is set up in the browser.

## What it does

![The overview: three domains with their policy, readiness, pass rate and daily messages](docs/screenshot.png)

- **Fetches reports over IMAP** from any mailbox (Gmail, Outlook.com, Fastmail, iCloud, your own
  server), from the folders you choose, leaving the mail untouched unless you ask for it to be
  marked read or moved. Reports are recognised by their content, zipped or gzipped or plain.
- **Keeps every report as it arrived** under `data/reports/<domain>/<year>/`, and can rebuild its
  database from that archive at any time.
- **Analyses them**: messages, DMARC pass rate and dispositions per domain and per day; the
  policy each receiver saw and how it changed; senders that authenticate but do not align; SPF
  and DKIM errors; spoofing sources grouped into ranges with their country and network.
- **Names the senders** behind source addresses (Google, Microsoft 365, Amazon SES, Brevo,
  SendGrid, Mailchimp and others, or the network they came from) and gives advice for each, such
  as which DKIM key a service needs. You can rename a sender and mark it as yours or not.
- **Judges enforcement readiness**: how much of your legitimate mail passes, and what moving to
  `p=quarantine`, `p=reject`, `pct=100` or strict alignment would block.
- **Tells forwarding from spoofing**, and shows reporter coverage, DKIM selectors and mail from
  subdomains.
- **Checks DNS daily**: the DMARC record (and the authorisation record for reports sent to
  another domain), SPF (including its 10-lookup limit), the DKIM selectors seen in reports and
  their key sizes, MX, MTA-STS and TLS-RPT, and notices when the DMARC or SPF record or a DKIM
  key changes.
- **Raises alerts** for problems in DNS, alignment failures, legitimate senders failing, spikes
  in failing mail, failing sources never seen before, receivers applying a policy other than the
  one you publish, reports that stop arriving and a mailbox that stops answering. Alerts are kept
  while they last and resolve themselves; new ones go out through
  [Apprise](https://github.com/caronc/apprise/wiki) (email, ntfy, Signal, Telegram, Slack and
  many more).
- **Ignores domains you don't own.** Anyone who can send mail to the report address can make a
  domain appear, so a domain can be ignored from its page: its reports are still kept, but it
  leaves the overview, the DNS checks and the alerts until it is followed again.

Source addresses are located offline, in DB-IP's free databases downloaded once a month, so no
address is sent to a geolocation service. Their reverse DNS names are looked up through the
resolver the host uses, which asks the DNS servers of the network each address belongs to; turn
reverse DNS off on the settings page to make no lookups about the addresses at all.

## Running it

```bash
mkdir dmarc-dashboard && cd dmarc-dashboard
curl -O https://raw.githubusercontent.com/jmerhar/dmarc-dashboard/main/docker-compose.yml
mkdir data && docker compose up -d
```

Open http://127.0.0.1:8000. The first visit walks through three steps:

1. **The first account.** Whoever opens a new installation first makes it, so do this before
   anyone else can reach the address.
2. **The mailbox**: host, port, user name and password, the folders to read, and what to do with
   a message once its reports are stored. "Test connection" logs in and counts what it would
   read. For Gmail, use an [app password](https://support.google.com/accounts/answer/185833)
   (it needs 2-Step Verification); a Gmail label is a folder of the same name, so a filter that
   labels report mail `DMARC` and the folder `DMARC` keep the fetcher to report mail.
3. **Alerts**: an Apprise URL, such as `mailto://user:password@smtp.example.com?to=me@example.com`
   or `ntfys://ntfy.sh/my-topic`, with a button that sends a test.

The settings page changes all of it later. The few settings that belong to the deployment rather
than the application, such as `PUBLIC_URL` for a reverse proxy and the user the containers run
as, are environment variables explained in `docker-compose.yml`. If the host's DNS answers for
your own domains differently from the internet (a local rewrite, split-horizon DNS), set
`DNS_SERVERS` to public resolvers so the DNS checks see the published records.

To receive reports at all, your domains' DMARC records need a `rua=mailto:` address that ends up
in the mailbox the fetcher reads.

### Importing reports you already have

```bash
docker compose exec dmarc-dashboard python -m dmarc_dashboard import /data/import/archive.zip
```

`import` takes report files, folders of them, or a zip archive of them (such as a downloaded
folder of saved attachments); put them under `./data` so the container can read them. A report
already kept is skipped.

### Commands

Run inside either container with `docker compose exec dmarc-dashboard python -m dmarc_dashboard`:

| Command | What it does |
|---|---|
| `import PATH...` | import report files, folders or zip archives |
| `fetch` | fetch new reports now (the interface's "Fetch now" does the same through the fetcher) |
| `dns-check` | check every domain's DNS records now and print the findings |
| `reparse` | rebuild the reports' rows from the archive |

### Data, backups and secrets

Everything lives in `./data`: the SQLite database, `secret.key`, the report archive, the
geolocation databases and the logs. Back up the whole directory.

The mailbox password and the Apprise URL are stored encrypted with `data/secret.key`, which the
application creates on first start. That keeps them out of database dumps and copies of the
database file; anyone who can read the whole data directory can still decrypt them, so protect
it like the password itself. Without the key the saved secrets cannot be read, and have to be
entered again.

## Developing

```bash
make install    # the backend's virtualenv and the frontend's packages
make check      # lint, the API contract, both suites and their coverage gates
make dev        # the stack with hot reload: the API on :8000, the interface on :5173
make test-integration   # the IMAP source against a GreenMail container (needs Docker)
make openapi    # after changing the API: re-export the schema and the interface's types
make lockfile   # after changing frontend/package.json: regenerate its lockfile (needs Docker)
make screenshot # re-render docs/screenshot.png from synthetic reports (needs Chrome)
```

The schema, the generated types and the lockfile are committed; `make check` fails while the
schema or the types differ from what the code produces.

`make help` lists the rest. Built on [jigkit](https://github.com/jmerhar/jigkit) for its
foundations and [devtools](https://github.com/jmerhar/devtools) for its build tooling.

| Path | What it holds |
|---|---|
| `backend/src/dmarc_dashboard/ingest/` | taking reports out of mail and files, parsing and archiving them |
| `backend/src/dmarc_dashboard/mail/` | the IMAP source |
| `backend/src/dmarc_dashboard/analysis/` | what the stored reports say |
| `backend/src/dmarc_dashboard/alerts/` | the conditions that raise alerts, and notifying |
| `backend/src/dmarc_dashboard/fetcher.py` | the companion service |
| `backend/src/dmarc_dashboard/dns_checks.py` | the daily DNS checks |
| `backend/src/dmarc_dashboard/enrich.py`, `senders.py` | address lookups, and naming senders |
| `backend/src/dmarc_dashboard/api/` | the API's routes |
| `backend/alembic/` | migrations, run by the web container before it serves |
| `backend/tests/` | pytest, against a throwaway database per test; `integration/` needs Docker |
| `frontend/src/` | the interface: `App.svelte`, `pages/`, `components/`, `lib/` |
| `frontend/icons/app-icon.svg` | the home-screen icon; `make app-icons` renders `frontend/public/icons/` |
| `bin/demo.py` | the screenshot's synthetic reports for `example.com`, `example.org` and `example.net`, imported into a throwaway data directory and captured with headless Chrome |

## Credits

IP geolocation by [DB-IP](https://db-ip.com), under CC BY 4.0.

## License

MIT
