# Requirements & Design

## User Stories & Acceptance Criteria

1. **As a security analyst, I want to parse login log lines so that I can extract the username, IP address, and login status.**
   - Acceptance criteria: Valid lines formatted as `TIMESTAMP | USER | IP | STATUS` return a tuple; empty or malformed lines are skipped without crashing.

2. **As a security analyst, I want to count failed login attempts per IP address so that I can see where failures come from.**
   - Acceptance criteria: Only `FAIL` events increment the IP counter; `SUCCESS` events are ignored.

3. **As an administrator, I want to flag IPs that exceed a failed-login threshold so that I can spot potential brute-force attempts.**
   - Acceptance criteria: Any IP with failures `>= threshold` is returned in sorted order; raising a `ValueError` if threshold is less than 1.

4. **As a user, I want to configure the failure threshold via an environment variable so that I do not hard-code settings in the source code.**
   - Acceptance criteria: Reads `FAIL_THRESHOLD` from environment variables and defaults to `3` if unset.

5. **As a user, I want a readable summary report printed to the console so that I can quickly review flagged IPs.**
   - Acceptance criteria: Displays total failed IPs and lists flagged IPs with their attempt counts, or states no threats were found.

## System Design

- **Architecture:** Split into `analyzer.py` (pure logic, parsing, validation) and `main.py` (file reading, environment config, CLI output).
- **Data Flow:** `sample.log` -> `parse_log_line()` -> `count_failed_logins()` -> `find_suspicious_ips()` -> `format_report()`.