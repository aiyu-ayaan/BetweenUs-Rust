# Deployment (Docker only)

BetweenUs ships as Docker images. Everything is configured from one `.env` file
next to `docker-compose.yml`.

## 1. Stacks

| File | Where | Services |
|---|---|---|
| `docker-compose.yml` | home server | `server` (bu-server + web client), `postgres`, `redis`, `cloudflared` |
| `deploy/edge/docker-compose.yml` | public edge VM | `coturn` (STUN + fallback relay) |
| `docker-compose.test.yml` | dev machine | throwaway `postgres` on `:55432` and `redis` on `:56379` for `cargo test` |

### Run locally (same stack as production)

```bash
scripts/init-env.sh              # .env with random secrets, BU_UID/BU_GID = you, data/ folders
docker compose up -d --build     # server + Postgres + Redis; http://localhost:8080, Swagger at /api/docs
```

The first account registered becomes the server admin.

Developing the server without rebuilding the image:

```bash
docker compose up -d postgres redis   # published on 127.0.0.1 only
cargo run -p bu-server           # reads .env; DATABASE_URL points at localhost
```

- `DATABASE_URL` and `REDIS_URL` in `.env` are for `cargo run`; inside compose
  the server always connects to the `postgres` and `redis` services.
- Upgrading an older `.env`: add `REDIS_PASSWORD`, `REDIS_URL` and
  `BU_REDIS_PORT` from `.env.example`. Compose refuses to start without
  `REDIS_PASSWORD`.
- The server container runs as `BU_UID:BU_GID`, so it can write `data/` on your
  machine. On a server, leave the default 10001 and `chown` the data paths.

## 2. Storage locations

Redis keeps nothing on disk (no persistence, `/data` is tmpfs), so it has no
path. Every persistent location is a host path set in `.env`. Point any of them at any
disk or directory; containers always see the same internal path.

| `.env` key | Default host path | Container path | Contents |
|---|---|---|---|
| `BU_MEDIA_PATH` | `./data/media` | `/data/media` | encrypted attachment blobs |
| `BU_POSTGRES_PATH` | `./data/postgres` | `/var/lib/postgresql/data` | database files |
| `BU_LOG_PATH` | `./data/logs` | `/data/logs` | server logs |
| `BU_BACKUP_PATH` | `./data/backups` | `/backups` | `pg_dump` output |

Example: media on a large HDD, database on an SSD.

```env
BU_MEDIA_PATH=/mnt/hdd/betweenus/media
BU_POSTGRES_PATH=/mnt/ssd/betweenus/postgres
```

### Media on S3 instead of local disk

Set `BU_STORAGE=s3` and the `S3_*` keys. Works with AWS S3, MinIO, Cloudflare
R2, Backblaze B2 and Wasabi. `BU_MEDIA_PATH` is then unused for blobs (only
temporary upload chunks, if any). With `S3_PRESIGNED_DOWNLOADS=true`, clients
fetch files straight from the bucket, so downloads skip the home connection and
the tunnel. The bucket can stay private; blobs are client-encrypted anyway.

The server container runs as UID 10001. Create its directories first:

```bash
mkdir -p "$BU_MEDIA_PATH" "$BU_LOG_PATH" && sudo chown -R 10001:10001 "$BU_MEDIA_PATH" "$BU_LOG_PATH"
```

## 3. Home server

```bash
scripts/init-env.sh         # or cp .env.example .env and fill in secrets; set paths
docker compose --profile tunnel up -d   # server, postgres, redis, cloudflared
docker compose logs -f server
```

- Cloudflare Tunnel: create a tunnel in the Cloudflare dashboard, set
  `CLOUDFLARE_TUNNEL_TOKEN`, and route your hostname to `http://server:8080`.
  No ports open on the home router.
- Without Cloudflare: `docker compose up -d` (no profile) starts only server,
  postgres and redis; put any TLS proxy in front of port `BU_HTTP_PORT`.

## 4. Edge VM (STUN + relay)

```bash
cd deploy/edge
cp ../../.env .env          # needs BU_TURN_* and BU_EDGE_PUBLIC_IP
docker compose up -d
```

coturn uses host networking so the UDP port range works. Open 3478/udp+tcp and
49152–49252/udp in the cloud firewall and in the host firewall. See
[P2P_MEDIA.md §4](P2P_MEDIA.md#4-reference-deployment-home-server--small-public-edge-vm).

## 5. Backups

```bash
docker compose exec postgres pg_dump -U betweenus betweenus | gzip > "$BU_BACKUP_PATH/db-$(date +%F).sql.gz"
```

Media blobs are already encrypted; copy `BU_MEDIA_PATH` with any file backup tool.
Keep `.env` (it holds `BU_ESCROW_KEY`) out of the database backup: the two
together open every account vault (ENCRYPTION.md §1).
