import pytest

from log_guard.analyzer import (
    count_failed_logins,
    find_suspicious_ips,
    format_report,
    parse_log_line,
)


def test_parse_log_line_valid():
    line = "2026-12-02 10:01:12 | ali | 192.168.1.15 | FAIL"
    assert parse_log_line(line) == ("ali", "192.168.1.15", "FAIL")


@pytest.mark.parametrize(
    "bad_line",
    [
        "",
        "   ",
        "incomplete | line",
        "2026-12-02 | ali | 192.168.1.15 | UNKNOWN",
    ],
)
def test_parse_log_line_edge_cases(bad_line):
    assert parse_log_line(bad_line) is None


def test_parse_log_line_invalid_type():
    with pytest.raises(TypeError):
        parse_log_line(123)  # type: ignore[arg-type]


def test_count_failed_logins():
    logs = [
        "2026-12-02 10:01:12 | ali | 10.0.0.1 | FAIL",
        "2026-12-02 10:01:15 | ali | 10.0.0.1 | FAIL",
        "2026-12-02 10:02:00 | sara | 10.0.0.2 | SUCCESS",
        "corrupted line",
    ]
    assert count_failed_logins(logs) == {"10.0.0.1": 2}


def test_find_suspicious_ips():
    failures = {"10.0.0.2": 4, "10.0.0.1": 3, "10.0.0.3": 1}
    assert find_suspicious_ips(failures, threshold=3) == ["10.0.0.1", "10.0.0.2"]


def test_find_suspicious_ips_invalid_threshold():
    with pytest.raises(ValueError):
        find_suspicious_ips({"10.0.0.1": 2}, threshold=0)


def test_format_report_empty():
    report = format_report({}, [])
    assert "Tracked IPs with failures: 0" in report
    assert "Suspicious IPs: none" in report