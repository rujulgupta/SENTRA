import os
import shutil
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_TEST_TMP_DIR = None
_ORIG_DB_PATH = None


def pytest_configure(config):
    """Isolate every pytest session onto a temporary SQLite database before app/db imports."""
    global _TEST_TMP_DIR, _ORIG_DB_PATH
    _TEST_TMP_DIR = tempfile.mkdtemp(prefix="sentra_pytest_")
    temp_db = Path(_TEST_TMP_DIR) / "sentra_test.db"
    os.environ["SENTRA_DB_PATH"] = str(temp_db)

    import config as sentra_config
    _ORIG_DB_PATH = sentra_config.DB_PATH
    sentra_config.DB_PATH = temp_db
    sentra_config.DATABASE_URL = f"sqlite:///{temp_db}"

    import database
    database.init_db()


def pytest_unconfigure(config):
    """Restore original config path and clean up the temporary test database directory."""
    global _TEST_TMP_DIR, _ORIG_DB_PATH
    if _ORIG_DB_PATH is not None:
        import config as sentra_config
        sentra_config.DB_PATH = _ORIG_DB_PATH
    if _TEST_TMP_DIR and os.path.isdir(_TEST_TMP_DIR):
        shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
    os.environ.pop("SENTRA_DB_PATH", None)
