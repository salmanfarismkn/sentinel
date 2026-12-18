# Scanner execution isolation

Production scans use three distinct trust zones:

```text
worker (DB/Redis + scanner-control)
  └─ authenticated bounded request ──> scanner runner (no DB/Redis network)
                                         └─ dedicated rootless Docker socket
                                              ├─ one ephemeral scanner container
                                              └─ internal egress network -> allowlist proxy
```

The worker receives no Docker socket. The scanner runner is a trusted
orchestrator and can control only a dedicated rootless Docker daemon. Scanner
containers receive read-only input, a separate per-run output mount, no
application credentials, no engine socket, and no direct network route.

## Host prerequisites

Create a dedicated unprivileged Linux account for the scanner Docker daemon.
Install Docker Engine's rootless prerequisites (`uidmap`,
`dbus-user-session`, `slirp4netns`, and `fuse-overlayfs`) using the Ubuntu
package manager, then install and enable the rootless daemon for that account.
Enable user lingering so its systemd user service survives logout. Do not use
the system/rootful Docker socket for scanner execution.

The rootless daemon socket is normally
`/run/user/<uid>/docker.sock`. Confirm its security options include
`name=rootless`:

```bash
DOCKER_HOST="unix:///run/user/<uid>/docker.sock" docker info --format '{{json .SecurityOptions}}'
```

Create a private staging directory owned by the same numeric UID/GID as the
rootless daemon:

```bash
sudo install -d -o <uid> -g <gid> -m 0700 /var/lib/sentinel/scanner-runner
```

Set `SCANNER_RUNNER_UID`, `SCANNER_RUNNER_GID`,
`SCANNER_ROOTLESS_DOCKER_SOCKET`, and `SCANNER_RUNNER_STAGING_DIR` in
`.env.production`. The staging path must be the same absolute host path seen
inside the runner container and by the rootless Docker daemon. The Compose
configuration refuses to create a missing staging path.

## Restricted egress proxy

Copy `.env.scanner-engine.example` to `.env.scanner-engine`. Adjust the allowed
domain list to the public registries and database endpoints required by the
deployment. Choose a non-overlapping IPv4 subnet for
`SENTINEL_SCANNER_EGRESS_CLIENT_SUBNET`, and keep the allowed-domain list and
subnet identical in `.env.production` and `.env.scanner-engine`. Set
`SENTINEL_SCANNER_EGRESS_PROXY_IMAGE` to the signed proxy digest from the same
release as the application.

Start the proxy and its networks using the rootless daemon, not the system
Docker context:

```bash
DOCKER_HOST="unix:///run/user/<uid>/docker.sock" \
  docker compose --env-file .env.scanner-engine \
  -f compose.scanner-engine.yaml pull
DOCKER_HOST="unix:///run/user/<uid>/docker.sock" \
  docker compose --env-file .env.scanner-engine \
  -f compose.scanner-engine.yaml up -d
```

The scanner network is Docker-internal. The proxy is the only container
attached to both that internal network and the outbound bridge. It accepts
HTTPS `CONNECT` requests only from the configured scanner subnet, on port 443,
and only for allowlisted domains. It denies private, loopback and link-local
destinations. It does not publish a host port or log authorization headers.
Check that `DOCKER_HOST="unix:///run/user/<uid>/docker.sock" docker network
inspect sentinel-scanner-egress --format '{{.Driver}}:{{.Internal}}'` returns
`bridge:true` and that the proxy is healthy.

The `.env.production` file must contain a random
`SENTINEL_SCANNER_RUNNER_TOKEN` and the immutable digest-pinned
`SENTINEL_SCANNER_IMAGE`. The rootless engine must have that exact scanner
image available. If the registry is private, authenticate the rootless account
with a narrowly scoped `read:packages` credential or transfer the already
verified image with `docker image save` / `docker image load`; do not put
registry credentials in the runner or scanner container.

## Production startup and updates

Deploy using the signed release images and the release Compose overlay. The
deployment requires the rootless engine and the scanner egress proxy to be
ready before the application worker can become healthy. The scanner runner's
readiness check verifies the explicit Unix socket, rootless daemon security
option, digest-pinned scanner image configuration, and internal egress network.

For each release, update `SENTINEL_SCANNER_IMAGE` and
`SENTINEL_SCANNER_EGRESS_PROXY_IMAGE` to the verified image digests. The
deployment workflow verifies that the configured socket is a rootless engine,
authenticates it with a read-only registry token, pulls the scanner and proxy
digests, waits for the proxy health check, and removes the temporary registry
login. The deploy SSH account must own the rootless daemon socket. Update the
proxy allowlist and deploy the newly signed proxy image only when an additional
public endpoint is approved.

On runner startup, only containers carrying the Sentinel scanner label are
removed, followed by leftover per-job workspaces. The Grype database cache is
preserved. Normal completion and failure paths also remove the scanner
container, its output files, and its temporary workspace. Scanner execution is
serialized by the runner.

Trivy scans of private registries requiring credentials intentionally fail
closed in runner mode. Registry credentials are not forwarded to a scanner
container. Do not enable private-registry scans in production until a
short-lived, read-only credential broker is implemented and reviewed.

## Local development and verification

The ordinary development Compose configuration explicitly sets scanner
execution to `local` and uses its development image, which includes scanner
tools. This mode is for isolated local development only and does not provide
the production per-scan container boundary.

The backend tests cover runner authentication, rootless-engine enforcement,
container policy, archive safety, bounded I/O, egress proxy allowlists, cleanup,
and adapter behavior. They do not prove that the Ubuntu rootless daemon,
Squid runtime policy, or deployed scanner image works in production. Validate
those on a disposable host before a controlled deployment; never use
production repositories or credentials for that exercise.
