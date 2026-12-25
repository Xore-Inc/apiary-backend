# Deploying the backend

The backend API (`backend-api` stack: `api` and `mounted`) and the backend
workers (`backend-workers` stack: `worker`, `importer`, `enrichment`,
`payload-inventory`, `cowrie-download-readable`, `services-adapter`) are swarm
stacks pinned to the homeserver. They all run CI-built images from GHCR, pinned
by digest in git. There is no local build.

`ops/swarm/stackctl.py` is in the APIARY repository.

## The chain

1. **Merge to `main`.** CI publishes `ghcr.io/xore-inc/honeypot-backend-service`
   and `honeypot-services-adapter` when their sources changed, and tests, scans
   and attests them first.
2. **Pin the digest.** CI pushes a branch `bump/images-<run>` with the new
   digests in all stack files. `tools/bump-pr.sh Xore-Inc/apiary-backend` in
   apiary-build opens the pull request.
3. **Merge that.** `tests/test_stacks.py` fails when the API and the workers
   would run different builds.
4. **Deploy after the merge**, API first, then the workers:

   ```bash
   ops/swarm/stackctl.py deploy backend-api
   ops/swarm/stackctl.py deploy backend-workers
   ```

   Each waits until every service update is `completed`, was rolled back by
   swarm (exit 3: the previous spec runs again; fix or revert the commit), or
   failed. Updates are `stop-first`: one writer per audit file, index and
   spool, so each service is briefly down while its task is replaced.
5. **Verify the running code, not the machinery.**
   - `docker service inspect backend-api_api --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}'`
     shows the new digest, and the task was created after the merge.
   - `/livez` reports the commit the image was built from as `revision`
     (#3315), and the boot log line carries it too. That is `source_commit` in
     the digest manifest: the merged commit, or an earlier one when the merge
     did not touch the backend.
   - `/readyz` and `/healthz` answer 200 on `backend-service:8081` from
     `backend-api_bff`. The dashboard's `/readyz` and `/healthz` answer 200
     and `/` answers 307 on `10.8.0.2:19092`.
   - For worker changes, query the index the changed loop writes, on
     documents indexed after the deploy.

## Once: references for old alerts

The worker loop `refs-backfill` gives the alerts from before APIARY#5328 their
events, sensor, session, address and file. It is in no stack by default and
walks the alerts once at each start of the worker.

1. Add `refs-backfill` to `WORKER_LOOPS` of `worker` in
   `stacks/backend-workers/stack.yml` and deploy. It only counts: the log line
   `refs-backfill ended` has `write=false` and what it would do.
2. Set `ALERT_REFS_WRITE: "1"` beside it and deploy again. Now it writes to
   `dashboard-alert-state-v1` and leaves an audit line with the counts. If it
   stops in the middle, the next start goes on from there.
3. Take both out again when the log says `refs-backfill ended` with
   `result="success"`.

It rests 2 seconds after every 200 alerts. `ALERT_REFS_PAUSE_SECONDS` (whole
seconds) changes that; with a value it can't read the job doesn't start and
says so. Every 5,000 alerts the log line `refs-backfill goes on` has the counts
and `look_up_ms`, how long a look-up takes now. The time it needs is about the
number of `events looked up` from step 1 times that, plus the rests.

It ends by itself, so that it doesn't get in the way of the others:

- when 5 look-ups in a row fail (rejected, partly read, or no answer within
  5 seconds), or another request 5 times in a row; it rests after each failure;
- when the last 100 look-ups took on average three times as long as the first
  300, and at least 200 ms.

The log then has `refs-backfill ended early` with the reason, and `refs-backfill
ended` with `result="error"` and the counts. The worker and its other loops go
on, and the job stays ended until the worker starts the next time. Start it
again when Elasticsearch is quiet: restart the worker service, or deploy with a
longer pause. A dry run starts from the beginning, a writing one goes on.

The way back is `WAY_BACK` in `backend-service/src/alert_refs.rs`, sent as
`POST dashboard-alert-state-v1/_update_by_query?conflicts=proceed&refresh=true`.

## Rollback

The way back is the previous image digest.

1. **Fast, no commit:** swarm keeps the spec from before the last update.
   Check that it holds the digest you want. A second deploy of the stack, a
   restart from the services page or `docker service update --force` also
   counts as an update, for every service it touches, and leaves the same
   digest in both; then only step 2 goes back:

   ```bash
   # on the homeserver
   docker service inspect backend-workers_worker --format \
     '{{.Spec.TaskTemplate.ContainerSpec.Image}} <- {{with .PreviousSpec}}{{.TaskTemplate.ContainerSpec.Image}}{{end}}'
   # on the workstation, one service or (without -s) the whole stack
   ops/swarm/stackctl.py rollback backend-workers -s backend-workers_worker
   ```

   Then revert the re-pin commit on `main`: until that is merged, the next
   `deploy` or sync applies the new digest again.
2. **Any older digest:** put it into `stacks/backend-api/stack.yml` and
   `stacks/backend-workers/stack.yml` in a PR (the digests are in the
   files' git history, and GHCR keeps the images), then `stackctl deploy` both
   stacks after the merge.

Going forward again is a normal `ops/swarm/stackctl.py deploy <stack>`. The
API and the workers have to run the same backend build, so roll both stacks
back unless the fault is in `services-adapter` alone. The same two steps work
for every other stack, Filebeat (`elk`) included.

Last proven on 2026-12-22 with `canary`: one image version back and forth again
with `stackctl rollback`, 45 seconds, both replicas up the whole time.
