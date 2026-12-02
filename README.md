# Log Guard

A small CLI tool that parses authentication logs and flags IP addresses exceeding a failed-login threshold.

## Documentation

Requirements, user stories, acceptance criteria, and system design are in [docs/requirements_and_design.md](docs/requirements_and_design.md).

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt