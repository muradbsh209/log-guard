import logging

logger = logging.getLogger(__name__)


def parse_log_line(line: str) -> tuple[str, str, str] | None:
    if not isinstance(line, str):
        raise TypeError("log line must be a string")

    cleaned = line.strip()
    if not cleaned:
        return None

    parts = [part.strip() for part in cleaned.split("|")]
    if len(parts) != 4:
        logger.warning("Skipping malformed log line: %s", cleaned)
        return None

    _, user, ip, status = parts
    if not user or not ip or status not in {"SUCCESS", "FAIL"}:
        logger.warning("Invalid fields in log line: %s", cleaned)
        return None

    return user, ip, status


def count_failed_logins(lines: list[str]) -> dict[str, int]:
    failures: dict[str, int] = {}
    for line in lines:
        parsed = parse_log_line(line)
        if parsed is None:
            continue
        _, ip, status = parsed
        if status == "FAIL":
            failures[ip] = failures.get(ip, 0) + 1
    return failures


def find_suspicious_ips(failures: dict[str, int], threshold: int = 3) -> list[str]:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    flagged = [ip for ip, count in failures.items() if count >= threshold]
    return sorted(flagged)


def format_report(failures: dict[str, int], suspicious: list[str]) -> str:
    lines = [f"Tracked IPs with failures: {len(failures)}"]
    if not suspicious:
        lines.append("Suspicious IPs: none")
        return "\n".join(lines)

    lines.append("Suspicious IPs:")
    for ip in suspicious:
        lines.append(f"  - {ip} ({failures[ip]} failed attempts)")
    return "\n".join(lines)

def build_summary_dict(failures: dict[str, int], suspicious: list[str]) -> dict[str, object]:
    """Return structured summary data for future JSON export."""
    return {"failures": failures, "suspicious_ips": suspicious}