"""E2E helper: create a fresh SQLite database through the real Alembic migrations, then run the real API entry point."""
import os, subprocess, sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
db = Path(os.environ["E2E_DB"])
db.unlink(missing_ok=True)
env = {**os.environ, "BREACHALERT_DATABASE_URL": f"sqlite:///{db.as_posix()}"}
subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=root / "backend", env={**env, "PYTHONPATH": str(root)}, check=True)
sys.exit(subprocess.run([sys.executable, "-m", "backend.app.asgi"], cwd=root, env=env).returncode)
