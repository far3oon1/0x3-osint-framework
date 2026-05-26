#!/bin/bash
set -e

MODE="${1:-portal}"

case "$MODE" in
    api)
        echo "Starting 0x3 OSINT Framework API server..."
        exec uvicorn osint_framework.api.server:app --host 0.0.0.0 --port 8443 --workers 4
        ;;
    portal)
        echo "Starting 0x3 OSINT Framework Portal..."
        exec uvicorn osint_framework.portal.server:app --host 0.0.0.0 --port 8000 --workers 2
        ;;
    cli)
        echo "0x3 OSINT Framework CLI ready. Use: 0x3-osint --help"
        exec /bin/bash
        ;;
    *)
        exec "$@"
        ;;
esac
