#!/usr/bin/env bash
# ./start.sh      light mode: no AI, about 50 MB of memory
# ./start.sh ai   unknown commands are answered by a local model (Ollama, several GB of memory)
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
    .venv/bin/pip install -q -r requirements.txt
fi

if [ "${1:-}" = "ai" ]; then
    export MIRAGE_LLM=1
    if [ -z "${MIRAGE_LLM_URL:-}" ] && ! curl -s -o /dev/null http://localhost:11434; then
        ollama_bin="$(command -v ollama || echo "$HOME/.local/opt/ollama/bin/ollama")"
        if [ ! -x "$ollama_bin" ]; then
            echo "Ollama is not installed. See https://ollama.com or run ./start.sh without 'ai'." >&2
            exit 1
        fi
        "$ollama_bin" serve >/dev/null 2>&1 &
        ollama_pid=$!
        trap 'kill "$ollama_pid" 2>/dev/null || true' EXIT   # do not leave it in memory
    fi
fi

.venv/bin/python -m mirage
