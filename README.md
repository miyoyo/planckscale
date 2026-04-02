# planckscale

An experimental answer to the question nobody asked: **how small can you make a Tailscale control plane?**

With vibe coding and dino juice, you can sate your curiosity too!

planckscale is a mostly functional Tailscale-compatible control server written in a single Zig file. It implements the Noise IK handshake, HTTP/2 over Noise, HPACK header compression, zstd framing, and streaming map responses — all targeting an **8 KiB RAM** / **32 KiB ROM** budget suitable for the CH32V003 microcontroller.

Real tailscale clients connect to it. They register, see peers, get map updates, and maintain streaming connections. It's a bunch of hacks together to babble the tailscale protocol... somewhat.

## What works

- **Noise IK handshake** (X25519 + ChaCha20-Poly1305 + BLAKE2s)
- **HTTP/2 over Noise** with HPACK (including Huffman-encoded paths)
- **Streaming map responses** with zstd multi-block framing
- **100 nodes**, 10 users, 1000 grants
- **poll()-based multiplexing** — up to 100 concurrent streaming connections
- **Per-connection Noise TX keys on disk** (12 bytes per stream slot in RAM)
- **Grant-based ACLs** — user, wildcard, member (untagged), tagged selectors
- **Tags** — 2 tags per node, tag-aware grant matching
- **Subnet routers** — advertised routes with admin approval
- **Exit nodes** — with admin approval, clients see "offers exit node"
- **Preauth keys** — per-user PAK for automated node registration
- **DERP relay** — points to Tailscale's public DERP servers (Amsterdam)
- **Admin web UI** at `/admin` — manage nodes, grants, tags, routes, exit nodes, PAKs
- **Live map push** — when nodes join or config changes, all streaming clients get updated maps

## Constraints

| Resource | Budget | Used |
|----------|--------|------|
| RAM | 8192 bytes | 6656 (struct) + 1536 (stack) |
| ROM/Disk | 32768 bytes | ~19264 (tables) + 13504 (spare) |
| Nodes | 100 max | 100 bytes each on disk, 7 bytes each in RAM |
| Grants | 1000 max | 6 bytes each on disk |
| Streams | 100 max | 12 bytes each in RAM, 32 bytes TX key on disk |
| Users | 10 | 4-bit user ID in flags byte |
| Tags per node | 2 | cached in RAM for fast grant matching |

## Disk layout

```
planckscale.db (32768 bytes)
├── Header (64 bytes)
│   ├── [0..8)    magic "PLNKSCL\x01"
│   ├── [8..40)   server X25519 key seed
│   ├── [40..42)  grant_count (u16 LE)
│   ├── [42]      pak_user
│   ├── [43]      pak_flags
│   └── [44..64)  reserved
├── Node table (offset 64, 100 × 100 bytes)
│   ├── [0..32)   node_key
│   ├── [32..64)  machine_key
│   ├── [64..96)  disco_key
│   ├── [96..98)  ip_suffix (u16 LE)
│   ├── [98]      user_id
│   └── [99]      flags
├── Grant table (offset 10064, 1000 × 6 bytes)
│   ├── [0] src_type  [1] src_id
│   ├── [2] dst_type  [3] dst_id
│   └── [4..6) proto_port (u16 LE)
├── TX key table (offset 16064, 100 × 32 bytes)
│   └── Per-stream Noise TX keys
├── Tag table (offset 19264, 100 × 2 bytes)
│   └── Per-node: [tag0, tag1] (0xFF = none)
├── Route table (offset 19464, 100 × 6 bytes)
│   └── Per-node: [flags, prefix_len, ipv4...]
└── Spare (offset 19264+800, ~12704 bytes)
```

## Building

Requires Zig 0.14+ (or zig master). Linux only.

```bash
./build.sh          # ReleaseFast + strip (~733 KB)
./build.sh small    # ReleaseSmall + strip (~546 KB)
./build.sh debug    # Debug build (for development)
```

Or manually:

```bash
zig build-exe -OReleaseFast planckscale.zig -fno-llvm -fno-lld
```

## Running

```bash
# Start the server (creates planckscale.db on first run)
./planckscale

# Server listens on :8080
# Admin UI: http://localhost:8080/admin
# Key endpoint: http://localhost:8080/key
```

## Connecting real Tailscale clients

```bash
# Start tailscaled
tailscaled --state=mem: --tun=userspace-networking &

# First, create a preauth key for a user via the admin API
curl -X POST http://localhost:8080/api/pak -d '3'   # PAK for user 3

# Connect a client
tailscale up --login-server=http://HOST:8080 --authkey=tskey-planck
```

The `--authkey` value doesn't matter for authentication (planckscale accepts any key) — the PAK just controls which user ID the node gets assigned to. Create a new PAK before each batch of nodes to assign them to different users.

## Container deployment

```bash
# Build
./build.sh
podman build -t planckscale .

# Run
podman run -d --rm --name planckscale -p 8080:8080 -v ./data:/data planckscale
```

## Testing with podman

The included `deploy-20.sh` script sets up a full test environment:

```bash
./deploy-20.sh          # Fresh deploy: 20 nodes, 10 users, grants, tags, routes
./deploy-20.sh --keep-db  # Restart server only, keep existing DB + containers
```

This creates:
- 20 tailscale clients (2 per user, users 0-9)
- 16 grants (per-user isolation, cross-tag, admin, monitoring)
- Tags on half the nodes (servers, databases, monitoring)
- One subnet router (10.50.0.0/16) and one exit node

## Admin API

All management is done through HTTP endpoints:

| Method | Endpoint | Body | Description |
|--------|----------|------|-------------|
| GET | `/admin` | - | Web UI |
| GET | `/api/nodes` | - | List all nodes (JSON) |
| GET | `/api/grants` | - | List all grants (JSON) |
| POST | `/api/node/delete` | `N` | Delete node by index |
| POST | `/api/grant/add` | `{"st":T,"si":I,"dt":T,"di":I,"p":P}` | Add grant |
| POST | `/api/grant/delete` | `N` | Delete grant by index |
| POST | `/api/tag/set` | `{"node":N,"tag":T,"slot":S}` | Set tag on node |
| POST | `/api/tag/clear` | `{"node":N,"slot":S}` | Clear tag from node |
| POST | `/api/route/set` | `{"node":N,"net":"A.B.C.D","pfx":P}` | Approve subnet route |
| POST | `/api/route/clear` | `N` | Clear route from node |
| POST | `/api/exit/set` | `N` | Approve node as exit node |
| POST | `/api/exit/clear` | `N` | Remove exit node approval |
| POST | `/api/pak` | `N` | Create preauth key for user N |

### Grant selector types

| Type | Value | Matches |
|------|-------|---------|
| `user` | 0 | Specific user ID |
| `*` | 2 | Any node |
| `member` | 3 | Untagged nodes only |
| `tagged` | 4 | Nodes with specific tag ID |

## How it works

planckscale implements the minimum viable Tailscale control protocol:

1. **Key exchange**: Client fetches server's machine key via `GET /key`
2. **Noise handshake**: Client upgrades to Noise IK (X25519 + ChaCha20-Poly1305 + BLAKE2s) via HTTP upgrade
3. **HTTP/2**: All subsequent communication is HTTP/2 over the encrypted Noise channel
4. **Registration**: Client sends `POST /machine/register` with its node key
5. **Map streaming**: Client sends `POST /machine/map` with `"Stream": true` — server sends the initial map response and keeps the connection open for updates
6. **Multiplexing**: Server uses `poll()` to manage up to 100 concurrent streaming connections, sending map updates when nodes join or configuration changes

### Memory architecture

The entire server state fits in a single 6656-byte struct (`RamState`). There is no heap allocation. Buffers are reused sequentially:

- `iobuf` (2048B): Noise frame receive, disk reads
- `h2buf` (512B): H2 frame payloads, HPACK headers
- `reqbuf` (512B): HTTP request bodies, H2 send buffer

Per-stream Noise TX keys (32 bytes each) are stored on disk and loaded on demand before each send, keeping the per-stream RAM cost to just 12 bytes.

## Limitations

- Single-threaded
- No TLS on the HTTP listener (Noise provides encryption)
- No MagicDNS resolution (clients get DNS config but resolution is client-side)
- Preauth key is global (one active PAK at a time, create new one before each user's nodes)
- Binary size on x86 Linux is ~546-733 KB due to Zig stdlib crypto; on bare metal CH32V003 with hand-rolled crypto, it would be somewhere around ~100 KB
- The `--authkey` value accepts any string, the PAK just sets the user ID
- Security? What security? No seriously, this uses a bunch of hacks that just so happen to not be rejected by the official tailscale client. If you use this in production, you only have yourself to blame.

## License

Experimental. Do whatever you want with it.
