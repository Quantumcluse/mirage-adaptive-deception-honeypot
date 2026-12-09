"""Health reporting: the daemon writes a JSON status file; ``mirage health`` checks it."""
from __future__ import annotations

import json
import os
import tempfile
import time

STATUS_CODES = {"ok": 0, "degraded": 1, "failed": 2}


def write_atomic(path: str, data: dict):
    """Write JSON so readers never see a partial file."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".health-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        if os.name == "posix":
            os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def check(path: str, max_age: float = 30.0):
    """Return (exit code, message) for a health file.

    0 ok, 1 degraded, 2 failed / missing / stale (daemon not updating it).
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return 2, f"no health file at {path} (is Mirage running?)"
    except (OSError, ValueError) as e:
        return 2, f"unreadable health file: {e}"
    age = time.time() - float(data.get("time", 0))
    if age > max_age:
        return 2, f"health file is stale ({age:.0f}s old); daemon hung or stopped"
    status = data.get("status", "failed")
    problems = "; ".join(data.get("problems", []))
    msg = f"{status.upper()}" + (f": {problems}" if problems else "")
    return STATUS_CODES.get(status, 2), msg
