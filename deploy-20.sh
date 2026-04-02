#!/bin/bash
cd "$(dirname "$0")"
API=http://127.0.0.1:8080

KEEP_DB=false
[ "$1" = "--keep-db" ] && KEEP_DB=true

# Cleanup
pkill -9 planckscale 2>/dev/null || true
if [ "$KEEP_DB" = false ]; then
  podman kill -a 2>/dev/null || true; podman rm -a 2>/dev/null || true
  sleep 0.3
  rm -f planckscale.db
  echo "[+] Fresh DB"
else
  sleep 0.3
  echo "[+] Keeping existing DB + containers"
fi

# Start server
./planckscale > /tmp/planckscale.log 2>&1 &
sleep 0.5
echo "[+] Server started (pid $!)"

if [ "$KEEP_DB" = false ]; then
# ── Grants ──────────────────────────────────────────────────────
for u in $(seq 0 9); do
  curl -s -X POST $API/api/grant/add -d "{\"st\":0,\"si\":$u,\"dt\":0,\"di\":$u,\"p\":0}" > /dev/null
done
curl -s -X POST $API/api/grant/add -d '{"st":4,"si":1,"dt":4,"di":2,"p":0}' > /dev/null
curl -s -X POST $API/api/grant/add -d '{"st":4,"si":2,"dt":4,"di":1,"p":0}' > /dev/null
curl -s -X POST $API/api/grant/add -d '{"st":0,"si":5,"dt":2,"di":0,"p":0}' > /dev/null
curl -s -X POST $API/api/grant/add -d '{"st":2,"si":0,"dt":0,"di":5,"p":0}' > /dev/null
curl -s -X POST $API/api/grant/add -d '{"st":4,"si":3,"dt":2,"di":0,"p":0}' > /dev/null
curl -s -X POST $API/api/grant/add -d '{"st":3,"si":0,"dt":3,"di":0,"p":0}' > /dev/null
echo "[+] 16 grants created"

# ── Nodes: 2 per user, 10 users ────────────────────────────────
# Layout:
#   u0: nodes 0,1    u1: nodes 2,3    u2: nodes 4,5
#   u3: nodes 6,7    u4: nodes 8,9    u5: nodes 10,11 (admin)
#   u6: nodes 12,13  u7: nodes 14,15  u8: nodes 16,17
#   u9: nodes 18,19
#
# Tags (even-indexed nodes):
#   tag:1 (servers):    nodes 0, 4, 8
#   tag:2 (databases):  nodes 2, 6, 12
#   tag:3 (monitoring): nodes 10, 14, 16
#   tag:1+tag:3:        node 18
#
# Routes:
#   node 14 (u7): subnet router 10.50.0.0/16
#   node 15 (u7): exit node

for u in $(seq 0 9); do
  # Create PAK for this user
  curl -s -X POST $API/api/pak -d "$u" > /dev/null
  for d in 0 1; do
    idx=$((u * 2 + d))
    podman run -d --rm --name "pn${idx}" \
      --net=slirp4netns:allow_host_loopback=true \
      docker.io/tailscale/tailscale \
      sh -c "tailscaled --state=mem: --tun=userspace-networking --socket=/tmp/ts.sock 2>/dev/null &
        sleep 2
        tailscale --socket=/tmp/ts.sock up \
          --login-server=http://10.0.2.2:8080 \
          --hostname=u${u}d${d} \
          --authkey=tskey-planck \
          --timeout=60s 2>&1
        sleep 600" > /dev/null 2>&1
    echo "  node $idx = u${u}d${d}"
    sleep 3
  done
done
echo "[+] 20 nodes registered"

# Wait for all to settle
echo "[+] Waiting 10s for streaming connections..."
sleep 10

# ── Tags ────────────────────────────────────────────────────────
for n in 0 4 8; do
  curl -s -X POST $API/api/tag/set -d "{\"node\":$n,\"tag\":1,\"slot\":0}" > /dev/null
done
for n in 2 6 12; do
  curl -s -X POST $API/api/tag/set -d "{\"node\":$n,\"tag\":2,\"slot\":0}" > /dev/null
done
for n in 10 14 16; do
  curl -s -X POST $API/api/tag/set -d "{\"node\":$n,\"tag\":3,\"slot\":0}" > /dev/null
done
# node 18: tag:1 + tag:3
curl -s -X POST $API/api/tag/set -d '{"node":18,"tag":1,"slot":0}' > /dev/null
curl -s -X POST $API/api/tag/set -d '{"node":18,"tag":3,"slot":1}' > /dev/null
echo "[+] Tags assigned"

# ── Routes ──────────────────────────────────────────────────────
# node 14: subnet router 10.50.0.0/16
curl -s -X POST $API/api/route/set -d '{"node":14,"net":"10.50.0.0","pfx":16}' > /dev/null
# node 15: exit node
curl -s -X POST $API/api/exit/set -d '15' > /dev/null
echo "[+] Node 14 = subnet router (10.50.0.0/16), Node 15 = exit node"
fi # end if !KEEP_DB

# ── Verify ──────────────────────────────────────────────────────
sleep 5
echo ""
echo "=== Nodes ==="
curl -s $API/api/nodes | python3 -c "
import json,sys
for n in json.load(sys.stdin):
    ip=f'100.64.{n[\"ip\"]>>8}.{n[\"ip\"]&255}'
    t=[]
    if n['t0']!=255: t.append(f'tag:{n[\"t0\"]}')
    if n['t1']!=255: t.append(f'tag:{n[\"t1\"]}')
    tags=','.join(t) if t else '-'
    rt=f'{n.get(\"rn\",\"-\")}/{n[\"rp\"]}' if n['rp']>0 else '-'
    ex='EXIT' if n['rf']&2 else '-'
    st=('A' if n['f']&0x40 else '-')+('O' if n['f']&0x10 else '-')
    print(f'  {n[\"ip\"]-1:2d}  {ip:14s}  u{n[\"u\"]}  {tags:12s}  route={rt:16s}  exit={ex:4s}  {st}')
"
echo ""
echo "=== Grants ==="
curl -s $API/api/grants | python3 -c "
import json,sys
S=['user','?','*','member','tagged','inet']
for i,g in enumerate(json.load(sys.stdin)):
    print(f'  {i:2d}: {S[g[\"st\"]]}:{g[\"si\"]} -> {S[g[\"dt\"]]}:{g[\"di\"]}  port={g[\"p\"] or \"any\"}')"

echo ""
echo "=== Peer check (sample) ==="
for n in 0 9 10 14 15 19; do
  peers=$(podman exec pn$n tailscale --socket=/tmp/ts.sock status 2>&1 | grep -c "100\.64\." || true)
  peers=$((peers - 1)); [ $peers -lt 0 ] && peers=0
  exit_info=$(podman exec pn$n tailscale --socket=/tmp/ts.sock status 2>&1 | grep "exit" || true)
  echo "  node $n: $peers peers${exit_info:+  [$exit_info]}"
done

echo ""
echo "[+] Done. Admin UI: http://127.0.0.1:8080/admin"
