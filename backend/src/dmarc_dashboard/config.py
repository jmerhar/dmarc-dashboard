"""Runtime configuration, read from the environment.

Built on jigkit's ``AppSettings``, which supplies the data directory, the database URL, the log
level and its rotating file, ``PUBLIC_URL``, ``COOKIE_SECURE``, ``FORWARDED_ALLOW_IPS``, ``TZ``
and ``REVISION``, and the rules every app shares: a blank variable means unset, and a secret can
be given as ``X`` or ``X_FILE`` but not both.
"""

from functools import lru_cache
from pathlib import Path

from jigkit.settings import AppSettings


class Settings(AppSettings):
    """Everything the application reads from its environment."""

    database_filename = "dmarc-dashboard.db"
    log_filename = "dmarc-dashboard.log"

    login_attempts_per_minute: int = 10

    #: The migrations' script directory, where the image keeps it (``ALEMBIC_DIR`` elsewhere): the
    #: fetcher and the maintenance commands check the database is at its head before they touch
    #: it.
    #: The DNS servers the DNS checks and reverse lookups ask, comma-separated addresses; unset,
    #: the system's. Checks need the records the rest of the internet sees, so a host whose own
    #: resolver answers differently for the checked domains (split-horizon DNS) names public ones.
    dns_servers: str | None = None

    alembic_dir: Path = Path("/app/alembic")


@lru_cache
def get_settings() -> Settings:
    """The process-wide settings, read once."""
    return Settings()
