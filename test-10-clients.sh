#!/bin/bash
set -e
cd /home/hidden/hst/planckscale

echo "=========================================="
echo "  planckscale: 10 real tailscale clients"
echo "=========================================="

# Clean up
podman rm -f $(podman ps -aq --filter name=planck-n) 2>/dev/null || true
pkill -9 planckscale 2>/dev/null || true
sleep 0.5
rm -f planckscale.db

# Create DB with wildcard grant pre-loaded
./planckscale > /tmp/ps_10.log 2>&1 &
PS_PID=$!
sleep 0.5
kill $PS_PID 2>/dev/null; sleep 0.3

python3 -c "
import struct
data = bytearray(open('planckscale.db', 'rb').read())
off = 10064  # DISK_GRANTS
data[off:off+6] = struct.pack('<BBBBH', 2, 0, 2, 0, 0)  # *→*
struct.pack_into('<H', data, 40, 1)  # grant_count=1
open('planckscale.db', 'wb').write(bytes(data))
print('Wrote wildcard grant to disk')
"

# Start server with grant pre-loaded
./planckscale > /tmp/ps_10.log 2>&1 &
PS_PID=$!
sleep 0.5
echo "Server started with wildcard grant (pid $PS_PID)"

# Launch 10 tailscale containers sequentially (planckscale is single-threaded)
for i in $(seq 0 9); do
    echo "Starting node $i..."
    podman run -d --rm --name planck-n$i \
      --net=slirp4netns:allow_host_loopback=true \
      docker.io/tailscale/tailscale \
      sh -c "
        tailscaled --state=mem: --tun=userspace-networking --socket=/tmp/ts.sock 2>/dev/null &
        sleep 2
        tailscale --socket=/tmp/ts.sock up \
          --login-server=http://10.0.2.2:8080 \
          --hostname=planck-n$i \
          --authkey=tskey-planck \
          --timeout=60s 2>/dev/null
        sleep 600
      " > /dev/null 2>&1
    sleep 4
done

echo ""
echo "All 10 nodes launched. Waiting 30s for map sync (clients reconnect)..."
sleep 30

echo ""
echo "=========================================="
echo "  Checking peer visibility"
echo "=========================================="

PASS=0
FAIL=0
for i in $(seq 0 9); do
    STATUS=$(podman exec planck-n$i tailscale --socket=/tmp/ts.sock status 2>&1 || echo "CONTAINER_ERROR")
    PEER_COUNT=$(echo "$STATUS" | grep -c "100\.64\." || true)
    # Subtract 1 for self
    PEER_COUNT=$((PEER_COUNT - 1))
    if [ "$PEER_COUNT" -lt 0 ]; then PEER_COUNT=0; fi

    SELF_IP=$(echo "$STATUS" | head -1 | awk '{print $1}')

    if [ "$PEER_COUNT" -ge 9 ]; then
        echo "  node $i ($SELF_IP): PASS peers=$PEER_COUNT"
        PASS=$((PASS + 1))
    else
        echo "  node $i ($SELF_IP): FAIL peers=$PEER_COUNT (expected >=9)"
        echo "    status: $(echo "$STATUS" | head -5)"
        FAIL=$((FAIL + 1))
    fi
done

echo ""
echo "=========================================="
echo "  Results: $PASS pass, $FAIL fail"
echo "=========================================="

# Show one node's full status for detail
echo ""
echo "=== Node 0 full status ==="
podman exec planck-n0 tailscale --socket=/tmp/ts.sock status 2>&1 || true

# Cleanup
echo ""
echo "Cleaning up..."
for i in $(seq 0 9); do
    podman rm -f planck-n$i 2>/dev/null || true
done
kill $PS_PID 2>/dev/null || true

echo "=== Server stack watermark ==="
grep "stack hwm" /tmp/ps_10.log | tail -1

exit $FAIL
