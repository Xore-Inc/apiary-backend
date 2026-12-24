#!/usr/bin/env bash
# Starts the built image as its stack does and asks it for the list of services, through its own
# socket. The answer comes from Docker, so this also proves that it reaches Docker. It only reads.
# usage: IMAGE=<image id or ref> scripts/smoke-services-adapter.sh
set -euo pipefail
name="smoke-services-adapter-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --network none --read-only --cap-drop ALL \
  -v /var/run/docker.sock:/var/run/docker.sock --tmpfs /run/services-adapter "$IMAGE" >/dev/null
ask='import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect("/run/services-adapter/control.sock")
s.sendall(b"GET /v1/services HTTP/1.0\r\nHost: services-adapter\r\n\r\n")
head, body = b"".join(iter(lambda: s.recv(65536), b"")).split(b"\r\n\r\n", 1)
assert head.split(b" ", 2)[1] == b"200", head
json.loads(body)
print("ok: the adapter answers with a list of services")'
for _ in $(seq 1 30); do
  if docker exec "$name" python3 -c "$ask" 2>/dev/null; then exit 0; fi
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
  sleep 1
done
echo "::error::the services adapter doesn't answer"
docker exec "$name" python3 -c "$ask" || true
docker logs "$name" 2>&1 | tail -20
exit 1
