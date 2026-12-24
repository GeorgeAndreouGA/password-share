# password-share

Self-hosted one-time secret links. Paste a password, get a link that opens once.

![Create page](docs/screenshots/1-create.png)

![What the recipient sees](docs/screenshots/3-recipient.png)

- The browser encrypts with AES-256-GCM. The key is the part of the link after `#`, which is never sent to the server.
- A secret is deleted the moment it is revealed, or after one hour if nobody opens it.
- Opening the link does not use it up. The recipient has to press **Reveal secret**, so chat and email link previews are harmless.
- Optional passphrase, destroyed after 5 wrong attempts.
- The sender can delete a link that has not been opened.
- Runs as one 14 MB container with no database, shell or third-party Go packages.

## Deploy

You need a Linux host with Docker, nginx and a TLS certificate. **HTTPS is required**: browsers only allow the encryption over a secure connection.

**1. Rootless Docker** (recommended, run once). Creates an unprivileged `pwshare` user that owns its own Docker daemon:

```sh
sudo ./deploy/setup-rootless-docker.sh
```

**2. Start the app** as that user:

```sh
cp .env.example .env      # set BASE_PATH, e.g. /example
docker compose up -d --build
```

The app now listens on `127.0.0.1:8080` only.

**3. nginx.** Adapt [`deploy/host_nginx.conf.example`](deploy/host_nginx.conf.example) to your domain and path. It redirects to https, sets HSTS and the TLS profile, rate limits the API and proxies the subpath.

## Settings

Set these in `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `BASE_PATH` | `/` | Path the site is served under, such as `/example` |
| `HOST_PORT` | `8080` | Local port nginx proxies to |
| `APP_NAME` | `Sealed` | Name in the header and page titles |
| `CREATE_PER_MINUTE` | `10` | New links per client address per minute |
| `ACCESS_PER_MINUTE` | `30` | Open or delete requests per client address per minute |
| `MAX_SECRETS` | `5000` | Most unopened secrets held at once (about 250 MB of disk at worst) |

Anyone who can reach the site can create links. To limit that to your team, use the optional sign-in block at the end of the nginx example.

## Hardening

| Area | What is in place |
|---|---|
| Host | Rootless Docker under a dedicated user, cgroup delegation so limits apply |
| Image | `FROM scratch`, static binary, base image pinned by digest, UID 65532, binary read-only and owned by root |
| Files | Data directory `0700`, secret files `0600`, `umask 077` |
| Container | Read-only filesystem, all capabilities dropped, `no-new-privileges`, default seccomp profile |
| Limits | 0.5 CPU, 128 MB memory with no swap, 64 processes, 4096 open files, no core dumps, capped logs |
| Network | Port bound to localhost, no outbound NAT |
| HTTP | Strict CSP with Trusted Types, no-referrer, no-store, anti-framing, cross-origin isolation, request size and time limits |
| Logs | Structured JSON, never secrets, keys or secret ids |
| Supply chain | No runtime dependencies, pinned CI actions, `govulncheck` and Trivy in CI, Dependabot |

Keep the host and Docker updated, and rebuild the image when Dependabot proposes a new base image.

## Limits of the design

- The server cannot read secrets, but whoever controls the server or the domain could serve altered JavaScript that does. This is true of any browser-based encryption, so protect the host and the deploy path.
- Anyone who gets the full link before the recipient can open it. A passphrase sent by another channel covers that case.
- Run one instance per data volume.
- A secret is deleted before it is sent to the recipient. If the connection drops at that moment, it is lost and the sender has to share it again.

## Develop

```sh
DATA_DIR=/tmp/secrets go run ./cmd/server      # http://localhost:8080
go test -race ./...

cd e2e && npm ci && npx playwright install chromium
BASE_URL=http://localhost:8080/ CREATE_PER_MINUTE=1000 npm test
```

For repeated browser test runs, start the server with higher `CREATE_PER_MINUTE` and `ACCESS_PER_MINUTE`.

Fonts are [Inter and IBM Plex Mono](web/static/fonts/OFL.txt), self-hosted. Secrets are shown in the monospace so `0 O` and `1 l I` cannot be confused.
