"""E2E helper: make a user's server-side sessions look idle/old without sleeping. Usage: expire_sessions.py DB idle|absolute"""
import sqlite3, sys
from datetime import datetime, timedelta, timezone

db, mode = sys.argv[1], sys.argv[2]
past = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S.%f")
con = sqlite3.connect(db)
col = "last_seen_at" if mode == "idle" else "expires_at"
n = con.execute(f"UPDATE auth_sessions SET {col} = ?", (past,)).rowcount
con.commit()
print(n)
