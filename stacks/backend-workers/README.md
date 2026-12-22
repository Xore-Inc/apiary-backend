# backend-workers (#3592, #3587 phase E group 4)

The background jobs, pinned to the homeserver (`node.labels.sensor == true`):

| Service | Writes |
|---|---|
| `worker` | alerts, rollups, attribution, correlation, threat intel, workbench reconcile |
| `importer` | analysis results and capture side files into ES |
| `enrichment` | `/opt/stacks/apiary/logs/enriched` (no network) |
| `payload-inventory` | the payload inventory index |
| `cowrie-download-readable` | chmod 0644 on Cowrie's `tmp*` downloads |
| `services-adapter` | the unix socket in `services-adapter-socket` |

The backend image is the GHCR build pinned by digest; the backend API runs
the same image, so a new backend build is a digest bump here as well.
Elasticsearch is `elasticsearch:9200` on `apiary-es`, Filebeat's stats are
`filebeat:5066` on `elk_metrics`.

## Secrets (once, from stdin, never on a command line)

On a Swarm manager, for each name:

```bash
read -rs v; printf %s "$v" | docker secret create backend-workers_<name>_v1 -; unset v
```

- `worker_es_password`, `importer_es_password`, `payload_inventory_es_password`: the Elasticsearch users of those three services.
- `self_ips`: the platform's own public addresses, separated by commas.

The values are in the essentials backup.

To change one, create `_v2` the same way, bump the name in `stack.yml` and
deploy.

## Rollback

Back to the previous image digest, together with `backend-api`: [`docs/BACKEND-DEPLOY.md`](../../docs/BACKEND-DEPLOY.md), "Rollback".
