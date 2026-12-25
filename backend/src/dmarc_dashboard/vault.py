"""The key the settings' secrets are encrypted with.

Both processes load it from the same file in the data directory before touching the database.
Encryption keeps the secrets out of database dumps and copies of the database file; anyone who
can read the whole data directory can still decrypt them.
"""

from pathlib import Path

from jigkit.crypto import Vault

#: The key file's name in the data directory.
KEY_FILE = "secret.key"

#: The vault the encrypted columns use; loaded by :func:`load_vault` at startup.
VAULT = Vault()


def load_vault(data_dir: Path) -> None:
    """Load the key from the data directory, creating it on first start."""
    VAULT.load(data_dir / KEY_FILE)
