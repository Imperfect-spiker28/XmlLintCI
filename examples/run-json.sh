#!/usr/bin/env bash
set -euo pipefail
echo 'Running XmlLintCI checks'
pytest -q
