#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
python -m pip check
python -m ruff check --select E4,E7,E9,F src tests ci deploy
python -m mypy src --ignore-missing-imports
python -m pytest
python -m pip_audit --disable-pip --require-hashes -r requirements.lock --progress-spinner off
python -m pip_audit --disable-pip --require-hashes -r ci/requirements.lock --progress-spinner off
python ci/scan_secrets.py
