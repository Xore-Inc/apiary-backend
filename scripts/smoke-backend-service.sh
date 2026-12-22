#!/usr/bin/env bash
# Starts the built image the way a deployment does and waits until it serves.
# usage: IMAGE=<image id or ref> scripts/smoke-backend-service.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# A throwaway token, so the start-up check for a missing one is part of the test.
SERVICE_TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
id=$(docker image inspect --format '{{.Id}}' "$IMAGE")
"$here/boot-smoke-image.sh" \
  --image-id "$id" \
  --keep-image \
  --name "smoke-backend-service-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}" \
  --container-port 8081 \
  --health-timeout 120 \
  --stub-es-env ELASTICSEARCH_URL \
  --env "SERVICE_TOKEN=$SERVICE_TOKEN" \
  --expect-status 'alive (/healthz)' /healthz 200 \
  --expect-json 'ready, against a stand-in for Elasticsearch (/readyz)' /readyz \
  'd["ready"] is True and d["cluster"] == "green"'
