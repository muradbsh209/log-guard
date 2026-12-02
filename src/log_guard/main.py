import logging
import os
from pathlib import Path

from log_guard.analyzer import (
    count_failed_logins,
    find_suspicious_ips,
    format_report,
)


def get_threshold() -> int:
    raw = os.environ.get("FAIL_THRESHOLD", "3")
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("FAIL_THRESHOLD must be an integer") from exc
    if value < 1:
        raise ValueError("FAIL_THRESHOLD must be at least 1")
    return value


def run(log_path: str = "data/sample.log") -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    threshold = get_threshold()
    lines = path.read_text(encoding="utf-8").splitlines()
    failures = count_failed_logins(lines)
    suspicious = find_suspicious_ips(failures, threshold=threshold)
    print(format_report(failures, suspicious))


if __name__ == "__main__":
    run()