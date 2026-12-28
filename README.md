# APIARY backend

The backend of [APIARY](https://github.com/Xore-Inc/APIARY), a honeypot platform. It answers every question the [dashboard](https://github.com/Xore-Inc/apiary-dashboard) asks and does all the computing: searching, counting, joining, decoding. The same program also runs the background jobs.

| Folder | What it is |
|---|---|
| `backend-service/` | The program, in Rust. `openapi.json` describes its API |
| `services-adapter/` | A small Python service that reads and restarts the platform's services through the Docker socket |
| `stacks/` | How both run in Docker Swarm |
| `backend-service/contracts/` | Pinned copies of files from other repositories that the backend depends on |
| `corpus/` | Invented attack sessions that the detection rules are tested with |
| `port-tests/` | Checks against a real Elasticsearch, run by hand |
| `docs/` | Deploying, certificates, who may call what, the [API contract](docs/API-CONTRACT.md) |

## Work on it

You need Rust; `backend-service/rust-toolchain.toml` picks the version.

```bash
cd backend-service
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --bin openapi > openapi.json   # after a change to the API
```

The other checks need the packages in `.github/requirements-ci.txt`:

```bash
python3 -m pytest tests services-adapter corpus
```

## Change something other repositories use

- **The API.** The dashboard holds a copy of `openapi.json`. Merge and deploy the backend first, then update the copy there.
- **Something the backend reads from elsewhere.** `scripts/contracts.py --stale` shows which copies are out of date, `--update` renews them. The tests then show whether anything breaks.

## Deploy

After a merge, CI builds the image and pushes a branch that puts its digest into the stack files. Open that as a pull request with `tools/bump-pr.sh Xore-Inc/apiary-backend` from [apiary-build](https://github.com/Xore-Inc/apiary-build), merge it, then deploy: [docs/BACKEND-DEPLOY.md](docs/BACKEND-DEPLOY.md).

`platform.json` tells APIARY which stacks and networks this repository has. It's generated; after a change to a stack file, run `tools/platform_file.py build --repo apiary-backend --write` from apiary-build.

## Bugs, ideas and questions

Read [how to open an issue](https://github.com/Xore-Inc/.github/blob/main/HOW-TO-OPEN-AN-ISSUE.md) first. Only the team opens pull requests.

## Reading the code

This repository was split out of APIARY in December 2026, with its history. In comments, `#1234` is an [APIARY issue](https://github.com/Xore-Inc/APIARY/issues). Paths that don't exist here, such as `sandbox/` or `vps/`, are in APIARY or in one of its other repositories.

Report security problems as described in [SECURITY.md](SECURITY.md).
