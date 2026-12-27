#!/bin/sh
# Keep local overlays consistent across restarts, including standby replicas.
set -eu
cd "$(dirname "$0")/../.."
if [ -d .omnitrix-local/pipeline ]; then
    set -- -f compose.pipeline.yaml "$@"
fi
if [ -f .omnitrix-local/tenable.enabled ]; then
    set -- -f compose.tenable.yaml "$@"
fi
if [ -f .omnitrix-local/performance.enabled ]; then
    set -- -f compose.performance.yaml "$@"
fi
if [ -d .omnitrix-local/signing ]; then
    exec docker compose --env-file .omnitrix-local/compose.env \
        --env-file .omnitrix-local/signing/demo.env -f compose.yaml -f compose.evidence.yaml "$@"
fi
exec docker compose --env-file .omnitrix-local/compose.env -f compose.yaml "$@"
