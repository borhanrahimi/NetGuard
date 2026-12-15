import os
from pathlib import Path


def data_dir() -> Path:
    """Folder for NetGuard's files (database, vendor list). Override with NETGUARD_HOME."""
    return Path(os.environ.get("NETGUARD_HOME", Path.home() / ".netguard"))
