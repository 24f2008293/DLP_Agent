#!/usr/bin/env bash
# Run the DLP agent on Linux or inside WSL (Ubuntu, Debian, Fedora, ...).
#   bash scripts/linux/start_agent.sh                # run continuously (--run)
#   bash scripts/linux/start_agent.sh --list-users   # any other agent option
# Uses config-linux.yaml + policy-linux.yaml; agent data and its Python venv live in ~/.dlp-agent.
set -euo pipefail
cd "$(dirname "$0")/../.."
VENV="$HOME/.dlp-agent/venv"
mkdir -p "$HOME/.dlp-agent"

if [ ! -x "$VENV/bin/python" ]; then
  echo "Creating Python environment in $VENV ..."
  python3 -m venv "$VENV" || { echo "Install it first: sudo apt install python3-venv  (Fedora: sudo dnf install python3)"; exit 1; }
fi
"$VENV/bin/python" -m pip install -q --upgrade pip >/dev/null
"$VENV/bin/python" -m pip install -q -r requirements.txt

if [ -z "${DLP_AGENT_TOKEN:-}" ]; then
  read -rsp "Token (the same one the Collector was started with): " DLP_AGENT_TOKEN; echo
  export DLP_AGENT_TOKEN
fi

if ! timeout 3 bash -c '</dev/tcp/127.0.0.1/4318' 2>/dev/null; then
  echo "WARNING: the Collector is not reachable at localhost:4318."
  if grep -qi microsoft /proc/version 2>/dev/null; then
    echo "  Inside WSL: turn on mirrored networking so WSL shares Windows' localhost."
    echo "  In Windows, create or edit %USERPROFILE%\.wslconfig with:"
    echo "      [wsl2]"
    echo "      networkingMode=mirrored"
    echo "  then run  wsl --shutdown  in PowerShell and open WSL again."
  fi
  echo "  Starting anyway: events stay in the local buffer until the Collector is reachable."
fi

if [ "$#" -eq 0 ]; then set -- --run; fi
exec "$VENV/bin/python" -m agent.main --config config-linux.yaml "$@"
