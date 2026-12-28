# backend-api (#3592 group 5, #3587 phase E)

The two HTTP services of the Rust backend, pinned to the homeserver (`node.labels.sensor == true`).

| Service | Port | Aliases on `bff` |
|---|---|---|
| `api` | 8081, mTLS 8443 | `backend-service`, `backend-api` |
| `mounted` | 8082, mTLS 8444 | `backend-service-mounted`, `backend-api-mounted` |

Both run the GHCR build of `backend-service`
pinned by digest, the same digest as the `backend-workers` stack. How a new
backend build reaches them: [`docs/BACKEND-DEPLOY.md`](../../docs/BACKEND-DEPLOY.md).

## Where each dependency comes from

| Need | From | Network |
|---|---|---|
| The dashboard | `backend-service:8081`, `backend-service-mounted:8082` (unchanged URLs) | `bff` (encrypted, attachable) |
| Elasticsearch | `elasticsearch:9200`, CA `/etc/apiary/es-ca` | `apiary-es` |
| Ollama (LLM search, reports) | `ollama:11434` | `llm_ollama` |
| Filebeat stats (source health) | `filebeat:5066` | `elk_metrics` |
| Canarytokens API, honeyfs implant | `10.8.0.2:19426`, `10.8.0.2:19428` | `egress` (not internal) |
| Services adapter | unix socket in the volume `services-adapter-socket` | none |
| Spools, results, uploads, request logs | host folders, see `stack.yml` | none |
| Audit and config history, script payloads | volume `dashboard-state` | none |

The dashboard's stack joins `backend-api_bff` itself.

**mTLS listeners (#3870).** They keep running inside the tasks on 8443/8444
and answer on `bff`. Compose also published them on the fibre link only
(`10.254.250.1:18481/18482`). A swarm host-mode port binds every address of
the node, so they are not published; nothing connected to them at the
cutover. Decision (Xore, 2026-12-21): they stay unpublished. A dashboard on
precision reaches them as a task on the encrypted `bff` overlay
([`docs/BACKEND-TLS.md`](../../docs/BACKEND-TLS.md), "A dashboard on
precision"); never a host publish.

## Uploads for the sandbox

`mounted` mounts `/var/lib/apiary-uploads`. Every upload gets a receipt in the
search store before its file is stored; while that cannot be written, uploads
answer 503. A caller that sends `idempotency_key` gets the same receipt for a
retry. `GET /api/v1/payloads/upload/reconciliation` on `mounted`
(administrators) counts pending receipts, stored receipts whose file is gone,
files without a receipt and abandoned temporary files, with the age of the
oldest; samples and tools apart. It changes nothing. A file without a receipt
is not proof that it may go: check again, and check the age, before removing
anything by hand. A finished file is published with a hard link, so the folder
has to be one file system; one that cannot link fails every upload with 500 and
keeps nothing.

## Audit trail

`/state/dashboard-audit.jsonl`, on the `dashboard-state` volume, written by
both services. A record is deleted a year after it was written. The file is
rotated at 8 MiB, and `DASHBOARD_AUDIT_KEEP_FILES` (1 to 100, the same value for
both services) limits how many rotated files are kept. The stack sets 100, at
most 808 MiB, so that the year decides and not the size; without the variable
it is 1. `oldest_record_at` below shows how far back the records go.

Every change writes one record after it was made and never waits on it or fails
for it. Nothing forwards the file anywhere, so "written" means on this disk.
To see whether records arrive, as an administrator read `health` in
`GET /api/v1/audit`: `accepted` 0 means nothing was done; `degraded` or
`failed` above 0 means records were lost, with `failed_by_cause`. The counts
are one process's since its start. `/metrics` has the same counts as
`apiary_backend_audit_*`. A loss starts and ends with one `[E-AUDIT]` line in
the service's log; look there first, then at the volume's space and rights.

## Secrets (once, from stdin, never on a command line)

On a Swarm manager, for each name:

```bash
read -rs v; printf %s "$v" | docker secret create backend-api_<name>_v1 -; unset v
```

| Name | Value |
|---|---|
| `api_es_password` | `BACKEND_ES_PASSWORD` |
| `mounted_es_password` | `BACKEND_MOUNTED_ES_PASSWORD` |
| `self_ips` | `HONEYPOT_SELF_IPS` |
| `self_domains` | `HONEYPOT_SELF_DOMAINS`: the content of `/etc/apiary/feeds-own-domains` on the homeserver |
| `service_token` | `DASHBOARD_SERVICE_TOKEN` |
| `actor_assertion_public_key` | `ACTOR_ASSERTION_PUBLIC_KEY` |
| `dev_service_token` | `DEV_SERVICE_TOKEN` |
| `dev_actor_assertion_public_key` | `DEV_ACTOR_ASSERTION_PUBLIC_KEY` |
| `share_link_secret` | `SHARE_LINK_SECRET` |
| `canary_secret_key` | `CANARY_SECRET_KEY` |
| `live_view_key` | `LIVE_VIEW_KEY` |

The values are in the essentials backup.

The internal handoff bundle of a run never carries our own addresses or domain names. It needs
both lists: `self_ips`, and our domain names in `self_domains` (commas or one per line; every name
under a listed one counts). A list without a usable name leaves every domain name out. When
`feeds-own-domains` changes, `self_domains` needs a new version too.

To replace one, create `_v2` the same way, bump the name
in `stack.yml` and deploy.

## Rollback

Back to the previous image digest, together with `backend-workers`: [`docs/BACKEND-DEPLOY.md`](../../docs/BACKEND-DEPLOY.md), "Rollback".

## Later: precision

Moving both services off the sensor host behind the host gateway (#3582
D1/D3, stack `host-gateway`) is a separate step: the host paths then come from
the gateway, the audit files get their own volume on precision, and the
placement changes to `node.labels.sensor == false`.
