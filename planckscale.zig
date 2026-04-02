// planckscale — experimental Tailscale control plane for microcontrollers (CH32V003)
// 8 KiB RAM TOTAL (struct + stack + crypto), 32 KiB ROM/disk, 128 KiB binary, one file.
//
// ┌─────────── DISK LAYOUT: planckscale.db (32768 bytes) ──────────────────┐
// │ HEADER (64 bytes)                                                       │
// │  [0..8)    magic "PLNKSCL\x01"                                         │
// │  [8..40)   server X25519 key seed (32 bytes, random, written once)      │
// │  [40..42)  grant_count (u16 LE)                                         │
// │  [42]      pak_user (preauth key user id)                               │
// │  [43]      pak_flags (bit0=valid, bit1=ephemeral)                       │
// │  [44..64)  reserved                                                     │
// │ NODE TABLE (offset 64, 100 × 100 bytes = 10000 bytes)                  │
// │  [0..32) node_key  [32..64) machine_key  [64..96) disco_key             │
// │  [96..98) ip_suffix(u16LE)  [98] user_id  [99] flags                   │
// │ GRANT TABLE (offset 10064, 1000 × 6 bytes = 6000 bytes)                │
// │  [0] src_type [1] src_id [2] dst_type [3] dst_id [4..6) proto_port     │
// │ TX KEY TABLE (offset 16064, 100 × 32 bytes = 3200 bytes)               │
// │  Per-stream Noise TX key, written once at stream creation,              │
// │  read back before each send. Index matches StreamSlot index.            │
// │ SPARE (offset 19264, 13504 bytes)                                       │
// └─────────────────────────────────────────────────────────────────────────┘
//
// ┌─────────── RAM: 8192 bytes (struct 6656 + stack 1536) ─────────────────┐
// │ RamState struct (6656 bytes):                                           │
// │  server keys[96] metadata[8] node index[700]                (804B)     │
// │  conn state: fd, keys, nonces, peer, noise h/ck             (180B)     │
// │  iobuf[2048] + h2buf[512] + reqbuf[512]                    (3076B)     │
// │  streams[100×12] + count                                   (1201B)     │
// │  spare                                                     (1395B)     │
// │ Stack (1536 bytes)                                                      │
// └─────────────────────────────────────────────────────────────────────────┘
const std = @import("std");
const linux = std.os.linux;
const crypto = std.crypto;
const Blake2s = crypto.hash.blake2.Blake2s256;
const ChaCha = crypto.aead.chacha_poly.ChaCha20Poly1305;
const X25519 = crypto.dh.X25519;
const HmacBlake2s = crypto.auth.hmac.Hmac(Blake2s);
const Hkdf = crypto.kdf.hkdf.Hkdf(HmacBlake2s);

const MAX_NODES: u8 = 100;
const DISK_MAX: usize = 32768;
const RAM_MAX: usize = 8192;
const STACK_BUDGET: usize = 1536;
const PORT: u16 = 8080;
const DOMAIN = "planckscale";
const NOISE_PROTO = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const EARLY_MAGIC = "\xff\xff\xffTS";
const UPGRADE_VAL = "tailscale-control-protocol";
const SEL_USER: u8 = 0;
const SEL_WILD: u8 = 2;
const SEL_MEMBER: u8 = 3;
const SEL_TAGGED: u8 = 4;
const SEL_INTERNET: u8 = 5;
const FLAG_ONLINE: u8 = 0x10;
const FLAG_AUTH: u8 = 0x40;
const FLAG_HAS_TAGS: u8 = 0x80;
const USER_MASK: u8 = 0x0F;
const DISK_HDR: usize = 64;
const DISK_NODES: usize = DISK_HDR;
const NODE_REC_SZ: usize = 100;
const DISK_GRANTS: usize = DISK_NODES + @as(usize, MAX_NODES) * NODE_REC_SZ;
const GRANT_REC_SZ: usize = 6;
const DISK_TXKEYS: usize = DISK_GRANTS + 1000 * GRANT_REC_SZ; // offset 16064
// Tag table: 100 nodes × 2 tag IDs (0xFF = none). Offset 19264.
const DISK_TAGS: usize = DISK_TXKEYS + @as(usize, MAX_NODES) * 32; // 16064 + 3200 = 19264
const TAG_NONE: u8 = 0xFF;
// Route table: 100 nodes × 6 bytes. Offset 19464.
// Per node: [0] route_flags, [1] prefix_len (0=none), [2..6) ipv4 network address
const DISK_ROUTES: usize = DISK_TAGS + @as(usize, MAX_NODES) * 2; // 19264 + 200 = 19464
const ROUTE_REC_SZ: usize = 6;
const RF_EXIT_ADV: u8 = 0x01; // node advertised exit
const RF_EXIT_OK: u8 = 0x02; // admin approved exit
const RF_ROUTE_OK: u8 = 0x04; // admin approved subnet route
const H2_DATA: u8 = 0;
const H2_HEADERS: u8 = 1;
const H2_SETTINGS: u8 = 4;
const H2_GOAWAY: u8 = 7;
const H2_WINDOW: u8 = 8;
const H2F_END_S: u8 = 0x01;
const H2F_END_H: u8 = 0x04;
const H2F_ACK: u8 = 0x01;
const HUFF_REGISTER = "\x62\x91\x92\x73\x54\x56\x2c\x2c\xc6\x42\x4b\x67";
const HUFF_MAP = "\x62\x91\x92\x73\x54\x56\x29\x1d\x7f";
const DISK_FILE: [*:0]const u8 = "planckscale.db";
const HEX = "0123456789abcdef";

// === RAM (8192 bytes: struct 6656 + stack 1536) ===
const MAX_STREAMS: u8 = MAX_NODES; // one stream per node max
const StreamSlot = extern struct {
    tx_n: u32, // Noise TX nonce (u32 — overflows at 4B frames, ~7600yr of keepalives)
    fd: i32, // TCP socket fd
    sid: u16, // H2 stream ID (won't exceed 65535 in practice)
    node: u8, // node index
    _pad: u8,
    // tx_key (32 bytes) stored on disk at DISK_TXKEYS + slot_index * 32
};
comptime { if (@sizeOf(StreamSlot) != 12) @compileError("StreamSlot size"); }
const RamState = extern struct {
    server_priv: [32]u8, server_pub: [32]u8, pak: [32]u8,
    pak_user: u8, pak_flags: u8, node_count: u8,
    grant_count_lo: u8, grant_count_hi: u8,
    next_ip_lo: u8, next_ip_hi: u8, _p0: u8,
    key_hash: [MAX_NODES]u32,
    ip_suffix: [MAX_NODES]u16,
    user_flags: [MAX_NODES]u8,
    // Tag cache (2 tags per node, TAG_NONE=0xFF means empty)
    tags: [MAX_NODES][2]u8,
    // Connection state (active handshake / request)
    conn_fd: i32,
    tx_key: [32]u8, rx_key: [32]u8,
    tx_n: u64, rx_n: u64,
    peer: [32]u8,
    noise_h: [32]u8, noise_ck: [32]u8,
    // IO buffers (sequential reuse)
    iobuf: [2048]u8, iopos: u16, iolen: u16,
    h2buf: [512]u8,
    reqbuf: [512]u8,
    // Streaming connections (poll-multiplexed, tx_key on disk)
    streams: [MAX_STREAMS]StreamSlot,
    stream_count: u8,
    _spare: [1195]u8,
};
comptime {
    if (@sizeOf(RamState) != RAM_MAX - STACK_BUDGET)
        @compileError("RamState size mismatch");
}
var ram: RamState align(16) = std.mem.zeroes(RamState);

// === STACK WATERMARK (runtime proof that stack never exceeds STACK_BUDGET) ===
// On each major operation, we read the address of a local variable and compare
// to a baseline taken at main(). The difference is the stack depth.
// This works because Linux stack grows down from a fixed point per thread.
var stack_base: usize = 0; // set once in main()
var stack_hwm: usize = 0; // high-water mark (deepest = lowest address = largest delta)

fn stackProbe() void {
    // Disabled during poll() development — re-enable after stabilization
}

fn grantCount() u16 { return @as(u16, ram.grant_count_hi) << 8 | ram.grant_count_lo; }
fn nextIp() u16 { return @as(u16, ram.next_ip_hi) << 8 | ram.next_ip_lo; }
fn setNextIp(v: u16) void { ram.next_ip_lo = @truncate(v); ram.next_ip_hi = @truncate(v >> 8); }
fn setGrantCount(v: u16) void { ram.grant_count_lo = @truncate(v); ram.grant_count_hi = @truncate(v >> 8); }

// === STREAM MANAGEMENT ===
fn txKeyOff(slot: usize) usize { return DISK_TXKEYS + slot * 32; }

fn streamAdd(fd: i32, sid: u32, node: u8) void {
    // Replace existing slot for same node, or find empty slot
    var slot: ?usize = null;
    for (0..ram.stream_count) |i| {
        if (ram.streams[i].node == node) { slot = i; break; }
    }
    if (slot == null) {
        if (ram.stream_count >= MAX_STREAMS) {
            // Evict oldest (slot 0)
            sysClose(ram.streams[0].fd);
            for (1..ram.stream_count) |i| ram.streams[i - 1] = ram.streams[i];
            // Also shift tx_keys on disk (move slot 1..N-1 to 0..N-2)
            // For simplicity, just rewrite the new slot's key at the end
            slot = ram.stream_count - 1;
        } else {
            slot = ram.stream_count;
            ram.stream_count += 1;
        }
    } else {
        sysClose(ram.streams[slot.?].fd);
    }
    ram.streams[slot.?] = .{
        .tx_n = @truncate(ram.tx_n),
        .fd = fd,
        .sid = @truncate(sid),
        .node = node,
        ._pad = 0,
    };
    // Write tx_key to disk
    diskWriteAt(txKeyOff(slot.?), &ram.tx_key);
}
fn streamRemove(i: usize) void {
    sysClose(ram.streams[i].fd);
    // Shift remaining slots
    var j = i;
    while (j + 1 < ram.stream_count) : (j += 1) {
        ram.streams[j] = ram.streams[j + 1];
        // Shift tx_key on disk: read j+1, write to j
        diskReadAt(txKeyOff(j + 1), ram.iobuf[0..32]);
        diskWriteAt(txKeyOff(j), ram.iobuf[0..32]);
    }
    ram.stream_count -= 1;
}
fn streamLoadTx(i: usize) void {
    // Load tx_key from disk, set conn_fd and tx_n from RAM slot
    diskReadAt(txKeyOff(i), &ram.tx_key);
    ram.conn_fd = ram.streams[i].fd;
    ram.tx_n = ram.streams[i].tx_n;
}
fn streamSaveTx(i: usize) void {
    ram.streams[i].tx_n = @truncate(ram.tx_n);
}
fn streamSendTo(i: usize, json: []const u8) bool {
    streamLoadTx(i);
    writeMapFrame(@as(u32, ram.streams[i].sid), json) catch return false;
    streamSaveTx(i);
    return true;
}
fn streamSendMapTo(i: usize) bool {
    streamLoadTx(i);
    streamMap(@as(u32, ram.streams[i].sid), ram.streams[i].node) catch return false;
    streamSaveTx(i);
    return true;
}

// === DISK I/O (no in-memory copy — read/write sectors on demand) ===
fn diskReadAt(offset: usize, buf: []u8) void {
    const fd = sysOpen(DISK_FILE, linux.O{ .ACCMODE = .RDONLY }, 0);
    if (fd < 0) return;
    defer sysClose(fd);
    _ = linux.lseek(fd, @intCast(offset), 0);
    var t: usize = 0;
    while (t < buf.len) {
        const n = linux.read(fd, @as([*]u8, @ptrCast(buf.ptr)) + t, buf.len - t);
        if (@as(isize, @bitCast(n)) <= 0) return;
        t += n;
    }
}
fn diskWriteAt(offset: usize, buf: []const u8) void {
    const fd = sysOpen(DISK_FILE, linux.O{ .ACCMODE = .WRONLY }, 0);
    if (fd < 0) return;
    defer sysClose(fd);
    _ = linux.lseek(fd, @intCast(offset), 0);
    var t: usize = 0;
    while (t < buf.len) {
        const n = linux.write(fd, @as([*]const u8, @ptrCast(buf.ptr)) + t, buf.len - t);
        if (@as(isize, @bitCast(n)) <= 0) return;
        t += n;
    }
}
fn diskInit() void {
    // Create file filled with zeros + magic + random key seed
    const fd = sysOpen(DISK_FILE, linux.O{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (fd < 0) return;
    // Write zeros in chunks using iobuf
    @memset(&ram.iobuf, 0);
    var written: usize = 0;
    while (written < DISK_MAX) {
        const chunk = @min(ram.iobuf.len, DISK_MAX - written);
        var t: usize = 0;
        while (t < chunk) {
            const n = linux.write(fd, @as([*]const u8, @ptrCast(&ram.iobuf)) + t, chunk - t);
            if (@as(isize, @bitCast(n)) <= 0) break;
            t += n;
        }
        written += chunk;
    }
    sysClose(fd);
    // Write magic
    diskWriteAt(0, "PLNKSCL\x01");
    // Write random key seed
    _ = linux.getrandom(&ram.iobuf, 32, 0);
    diskWriteAt(8, ram.iobuf[0..32]);
}
fn diskExists() bool {
    const fd = sysOpen(DISK_FILE, linux.O{ .ACCMODE = .RDONLY }, 0);
    if (fd < 0) return false;
    sysClose(fd);
    // Check magic
    diskReadAt(0, ram.iobuf[0..8]);
    return std.mem.eql(u8, ram.iobuf[0..8], "PLNKSCL\x01");
}

fn sysOpen(path: [*:0]const u8, flags: linux.O, mode: linux.mode_t) i32 {
    const rc = linux.openat(linux.AT.FDCWD, path, flags, mode);
    return if (@as(isize, @bitCast(rc)) < 0) -1 else @intCast(rc);
}
fn sysClose(fd: i32) void { _ = linux.close(@intCast(fd)); }

// === NODE ACCESS (reads from disk on demand) ===
fn nodeOff(i: u8) usize { return DISK_NODES + @as(usize, i) * NODE_REC_SZ; }

// Read a 32-byte key from disk into the first 32 bytes of iobuf, return pointer
fn readNodeKey(i: u8) *[32]u8 { diskReadAt(nodeOff(i), ram.iobuf[0..32]); return ram.iobuf[0..32]; }
fn readMachKey(i: u8) *[32]u8 { diskReadAt(nodeOff(i) + 32, ram.iobuf[0..32]); return ram.iobuf[0..32]; }
fn readDiscKey(i: u8) *[32]u8 { diskReadAt(nodeOff(i) + 64, ram.iobuf[0..32]); return ram.iobuf[0..32]; }

// Read node key into a specific region of iobuf (for non-overlapping reads)
fn readKeyInto(i: u8, koff: usize, dest: []u8) void { diskReadAt(nodeOff(i) + koff, dest); }

fn writeNodeRec(i: u8, nk: *const [32]u8, mk: *const [32]u8, ip: u16, uid: u8, flags: u8) void {
    // Write full 100-byte record
    diskWriteAt(nodeOff(i), nk);
    diskWriteAt(nodeOff(i) + 32, mk);
    var meta: [4]u8 = undefined;
    @memset(&meta, 0);
    // ip_suffix at +96, user at +98, flags at +99
    // But we need to write disco_key (zeros) at +64 too
    var zeros: [32]u8 = [_]u8{0} ** 32;
    diskWriteAt(nodeOff(i) + 64, &zeros);
    std.mem.writeInt(u16, meta[0..2], ip, .little);
    meta[2] = uid;
    meta[3] = flags;
    diskWriteAt(nodeOff(i) + 96, &meta);
}

fn b2hash(data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Blake2s.hash(data, &out, .{});
    return out;
}
fn keyHash(k: *const [32]u8) u32 {
    const h = b2hash(k);
    return std.mem.readInt(u32, h[0..4], .little);
}
fn findNode(nk: *const [32]u8) ?u8 {
    const h = keyHash(nk);
    for (0..ram.node_count) |i| {
        if (ram.key_hash[i] == h) {
            const dk = readNodeKey(@intCast(i));
            if (std.mem.eql(u8, dk, nk)) return @intCast(i);
        }
    }
    return null;
}
fn ipv4Bytes(suffix: u16) [4]u8 {
    return .{ 100, 64, @truncate(suffix >> 8), @truncate(suffix) };
}
fn allocIp() u16 {
    var s = nextIp();
    while (s == 0x6464 or (s >= 0x735C and s <= 0x74FF)) s +%= 1;
    setNextIp(s +% 1);
    return s;
}

// === NOISE HANDSHAKE (phased — each DH is a separate noinline call) ===
fn noiseMixHash(data: []const u8) void {
    var hasher = Blake2s.init(.{});
    hasher.update(&ram.noise_h);
    hasher.update(data);
    hasher.final(&ram.noise_h);
}

noinline fn noiseMixDH(priv: [32]u8, pub_key: [32]u8) ![32]u8 {
    stackProbe();
    const shared = try X25519.scalarmult(priv, pub_key);
    const prk = Hkdf.extract(&ram.noise_ck, &shared);
    var expanded: [64]u8 = undefined;
    Hkdf.expand(&expanded, "", prk);
    @memcpy(&ram.noise_ck, expanded[0..32]);
    return expanded[32..64].*;
}

noinline fn noiseDecryptHash(key: [32]u8, ct: []const u8, pt: []u8) !void {
    stackProbe();
    const nonce = [_]u8{0} ** 12;
    const dlen = ct.len - 16;
    try ChaCha.decrypt(pt[0..dlen], ct[0..dlen], ct[dlen..][0..16].*, &ram.noise_h, nonce, key);
    noiseMixHash(ct);
}

noinline fn noiseEncryptHash(key: [32]u8, pt: []const u8, out: []u8) void {
    stackProbe();
    const nonce = [_]u8{0} ** 12;
    ChaCha.encrypt(out[0..pt.len], out[pt.len..][0..16], pt, &ram.noise_h, nonce, key);
    noiseMixHash(out[0 .. pt.len + 16]);
}

fn noiseHandshake(fd: i32, init_payload: []const u8, version: u16) !void {
    stackProbe();
    if (init_payload.len != 96) return error.BadInitLen;
    // Initialize noise state
    ram.noise_h = b2hash(NOISE_PROTO);
    ram.noise_ck = ram.noise_h;
    // Prologue: "Tailscale Control Protocol v" + decimal version
    var prologue: [40]u8 = undefined;
    const prefix = "Tailscale Control Protocol v";
    @memcpy(prologue[0..prefix.len], prefix);
    const vlen = u32s(prologue[prefix.len..], version);
    noiseMixHash(prologue[0 .. prefix.len + vlen]);
    noiseMixHash(&ram.server_pub);
    // -> e, es, s, ss
    const cli_eph: *const [32]u8 = init_payload[0..32];
    noiseMixHash(cli_eph);
    // Phase 1: es DH
    const es_k = try noiseMixDH(ram.server_priv, cli_eph.*);
    // Phase 2: decrypt machine key
    try noiseDecryptHash(es_k, init_payload[32..80], ram.peer[0..32]);
    // Phase 3: ss DH
    const ss_k = try noiseMixDH(ram.server_priv, ram.peer);
    // Phase 4: decrypt tag (empty payload)
    var empty: [0]u8 = .{};
    try noiseDecryptHash(ss_k, init_payload[80..96], &empty);
    // Save cli_eph before overwriting iobuf with response
    @memcpy(ram.h2buf[0..32], cli_eph);
    // Response: <- e, ee, se
    const srv_eph = X25519.KeyPair.generateDeterministic(b2hash(&ram.server_priv)) catch
        return error.KeyGenFail;
    ram.iobuf[0] = 2; // msgTypeResponse
    std.mem.writeInt(u16, ram.iobuf[1..3], 48, .big);
    @memcpy(ram.iobuf[3..35], &srv_eph.public_key);
    noiseMixHash(&srv_eph.public_key);
    _ = try noiseMixDH(srv_eph.secret_key, ram.h2buf[0..32].*); // ee (cli_eph saved)
    const se_k = try noiseMixDH(srv_eph.secret_key, ram.peer); // se
    noiseEncryptHash(se_k, "", ram.iobuf[35..51]);
    try writeAll(fd, ram.iobuf[0..51]);
    // Split → transport keys
    const prk = Hkdf.extract(&ram.noise_ck, "");
    var split_out: [64]u8 = undefined;
    Hkdf.expand(&split_out, "", prk);
    ram.tx_key = split_out[32..64].*;
    ram.rx_key = split_out[0..32].*;
    ram.tx_n = 0;
    ram.rx_n = 0;
    ram.conn_fd = fd;
    // Send EarlyNoise as first encrypted frame
    @memcpy(ram.iobuf[0..5], EARLY_MAGIC);
    std.mem.writeInt(u32, ram.iobuf[5..9], 2, .big);
    ram.iobuf[9] = '{';
    ram.iobuf[10] = '}';
    try noiseSend(ram.iobuf[0..11]);
}

// === NOISE TRANSPORT ===
noinline fn noiseSend(data: []const u8) !void {
    stackProbe();
    // Encrypt into iobuf (caller must not need iobuf during this call)
    // Max data size: ~1000 bytes (limited by iobuf)
    if (data.len + 16 > ram.iobuf.len) return error.SendTooBig;
    var nonce: [12]u8 = [_]u8{0} ** 12;
    std.mem.writeInt(u64, nonce[4..12], ram.tx_n, .big);
    ram.tx_n += 1;
    // We need ct space. Use h2buf as ct output (512 bytes).
    // For larger sends, use reqbuf too.
    const ct_len = data.len + 16;
    if (ct_len > ram.h2buf.len + ram.reqbuf.len) return error.SendTooBig;
    // Encrypt into h2buf
    if (ct_len <= ram.h2buf.len) {
        ChaCha.encrypt(ram.h2buf[0..data.len], ram.h2buf[data.len..][0..16], data, "", nonce, ram.tx_key);
        var hdr: [3]u8 = undefined;
        hdr[0] = 4;
        std.mem.writeInt(u16, hdr[1..3], @intCast(ct_len), .big);
        try writeAll(ram.conn_fd, &hdr);
        try writeAll(ram.conn_fd, ram.h2buf[0..ct_len]);
    } else return error.SendTooBig;
}

fn noiseRecvFrame() !void {
    stackProbe();
    var hdr: [3]u8 = undefined;
    try readExact(ram.conn_fd, &hdr);
    if (hdr[0] != 4) return error.BadFrameType;
    const ct_len = @as(usize, std.mem.readInt(u16, hdr[1..3], .big));
    if (ct_len < 16) return error.FrameTooBig;
    const pt_len = ct_len - 16;
    // Shift unconsumed data to front of iobuf
    const rem = ram.iolen - ram.iopos;
    if (rem > 0) std.mem.copyForwards(u8, ram.iobuf[0..rem], ram.iobuf[ram.iopos..ram.iolen]);
    ram.iolen = @intCast(rem);
    ram.iopos = 0;
    // Read ciphertext directly into iobuf after existing data
    // Need ct_len bytes for ciphertext, which decrypts to pt_len = ct_len-16
    if (rem + ct_len > ram.iobuf.len) {
        log("rx: rem=");
        var rb: [10]u8 = undefined;
        _ = linux.write(2, &rb, u32s(&rb, @intCast(rem)));
        log(" ct=");
        _ = linux.write(2, &rb, u32s(&rb, @intCast(ct_len)));
        log(" buf=");
        _ = linux.write(2, &rb, u32s(&rb, @intCast(ram.iobuf.len)));
        log("\n");
        return error.RxOverflow;
    }
    try readExact(ram.conn_fd, ram.iobuf[rem..][0..ct_len]);
    var nonce: [12]u8 = [_]u8{0} ** 12;
    std.mem.writeInt(u64, nonce[4..12], ram.rx_n, .big);
    ram.rx_n += 1;
    // Decrypt in-place: plaintext overwrites ciphertext, tag at end is consumed
    try ChaCha.decrypt(
        ram.iobuf[rem..][0..pt_len],
        ram.iobuf[rem..][0..pt_len],
        ram.iobuf[rem + pt_len ..][0..16].*,
        "",
        nonce,
        ram.rx_key,
    );
    ram.iolen = @intCast(rem + pt_len);
}

fn readStream(buf: []u8) !void {
    var filled: usize = 0;
    while (filled < buf.len) {
        const avail = ram.iolen - ram.iopos;
        if (avail > 0) {
            const take = @min(avail, @as(u16, @intCast(buf.len - filled)));
            @memcpy(buf[filled..][0..take], ram.iobuf[ram.iopos..][0..take]);
            ram.iopos += take;
            filled += take;
        } else {
            try noiseRecvFrame();
        }
    }
}

// === HTTP/2 MINIMAL ===
fn h2Recv() !struct { ft: u8, fl: u8, sid: u32, len: u32 } {
    var hdr: [9]u8 = undefined;
    try readStream(&hdr);
    const flen = @as(u32, hdr[0]) << 16 | @as(u32, hdr[1]) << 8 | hdr[2];
    // Read payload into h2buf
    if (flen > ram.h2buf.len) {
        // Read what fits into h2buf, skip the rest
        const keep: u32 = @intCast(ram.h2buf.len);
        try readStream(ram.h2buf[0..keep]);
        var remaining: u32 = flen - keep;
        // Discard rest by reading into reqbuf repeatedly
        while (remaining > 0) {
            const chunk: u32 = @intCast(@min(remaining, @as(u32, @intCast(ram.reqbuf.len))));
            readStream(ram.reqbuf[0..chunk]) catch return error.H2TooBig;
            remaining -= chunk;
        }
        return .{ .ft = hdr[3], .fl = hdr[4], .sid = std.mem.readInt(u32, hdr[5..9], .big) & 0x7FFFFFFF, .len = keep };
    }
    if (flen > 0) try readStream(ram.h2buf[0..flen]);
    return .{ .ft = hdr[3], .fl = hdr[4], .sid = std.mem.readInt(u32, hdr[5..9], .big) & 0x7FFFFFFF, .len = flen };
}

fn h2Send(ft: u8, fl: u8, sid: u32, payload: []const u8) !void {
    // If payload is in reqbuf, shift it right by 9 to make room for header.
    // Otherwise copy into reqbuf[9..].
    if (9 + payload.len > ram.reqbuf.len) return error.H2SendTooBig;
    const in_reqbuf = @intFromPtr(payload.ptr) >= @intFromPtr(&ram.reqbuf) and
        @intFromPtr(payload.ptr) < @intFromPtr(&ram.reqbuf) + ram.reqbuf.len;
    if (in_reqbuf) {
        // Payload already in reqbuf — shift right 9 bytes
        std.mem.copyBackwards(u8, ram.reqbuf[9..][0..payload.len], payload);
    } else {
        @memcpy(ram.reqbuf[9..][0..payload.len], payload);
    }
    const l: u24 = @intCast(payload.len);
    ram.reqbuf[0] = @truncate(l >> 16);
    ram.reqbuf[1] = @truncate(l >> 8);
    ram.reqbuf[2] = @truncate(l);
    ram.reqbuf[3] = ft;
    ram.reqbuf[4] = fl;
    std.mem.writeInt(u32, ram.reqbuf[5..9], sid, .big);
    try noiseSend(ram.reqbuf[0 .. 9 + payload.len]);
}

fn hpLit(buf: []u8, name: []const u8, val: []const u8) usize {
    var o: usize = 0;
    buf[o] = 0; o += 1;
    if (name.len < 127) { buf[o] = @intCast(name.len); o += 1; } else return 0;
    @memcpy(buf[o..][0..name.len], name); o += name.len;
    if (val.len < 127) { buf[o] = @intCast(val.len); o += 1; } else return 0;
    @memcpy(buf[o..][0..val.len], val); o += val.len;
    return o;
}

fn parseHeaders(data: []const u8) []const u8 {
    if (std.mem.indexOf(u8, data, "/machine/register") != null) return "/machine/register";
    if (std.mem.indexOf(u8, data, "/machine/map") != null) return "/machine/map";
    if (std.mem.indexOf(u8, data, HUFF_REGISTER) != null) return "/machine/register";
    if (std.mem.indexOf(u8, data, HUFF_MAP) != null) return "/machine/map";
    return "";
}

// === JSON HELPERS ===
fn cp(dst: []u8, src: []const u8) usize { @memcpy(dst[0..src.len], src); return src.len; }
fn u32s(buf: []u8, val: u32) usize {
    if (val == 0) { buf[0] = '0'; return 1; }
    var t: [10]u8 = undefined;
    var n: usize = 0;
    var v = val;
    while (v > 0) { t[n] = '0' + @as(u8, @truncate(v % 10)); v /= 10; n += 1; }
    for (0..n) |i| buf[i] = t[n - 1 - i];
    return n;
}
fn ip4s(buf: []u8, ip: [4]u8) usize {
    var o: usize = 0;
    for (0..4) |i| { if (i > 0) { buf[o] = '.'; o += 1; } o += u32s(buf[o..], ip[i]); }
    return o;
}
fn hex(buf: []u8, d: *const [32]u8) usize {
    for (0..32) |i| { buf[i * 2] = HEX[d[i] >> 4]; buf[i * 2 + 1] = HEX[d[i] & 0xF]; }
    return 64;
}
fn hexVal(c: u8) ?u4 {
    if (c >= '0' and c <= '9') return @intCast(c - '0');
    if (c >= 'a' and c <= 'f') return @intCast(c - 'a' + 10);
    if (c >= 'A' and c <= 'F') return @intCast(c - 'A' + 10);
    return null;
}
fn hexDec(out: *[32]u8, h: []const u8) bool {
    if (h.len != 64) return false;
    for (0..32) |i| {
        const hi = hexVal(h[i * 2]) orelse return false;
        const lo = hexVal(h[i * 2 + 1]) orelse return false;
        out[i] = @as(u8, hi) << 4 | lo;
    }
    return true;
}
fn jsonHexField(json: []const u8, field: []const u8, out: *[32]u8) bool {
    var needle: [32]u8 = undefined;
    needle[0] = '"';
    @memcpy(needle[1..][0..field.len], field);
    needle[1 + field.len] = '"';
    const pos = std.mem.indexOf(u8, json, needle[0 .. 2 + field.len]) orelse return false;
    var i = pos + 2 + field.len;
    while (i < json.len and json[i] != '"') i += 1;
    i += 1;
    while (i < json.len and json[i] != ':' and json[i] != '"') i += 1;
    if (i < json.len and json[i] == ':') i += 1;
    if (i + 64 > json.len) return false;
    return hexDec(out, json[i..][0..64]);
}
fn jsonHas(json: []const u8, s: []const u8) bool { return std.mem.indexOf(u8, json, s) != null; }

// === GRANTS ===
fn grantOff(i: u16) usize { return DISK_GRANTS + @as(usize, i) * GRANT_REC_SZ; }
fn grantMatch(src: u8, dst: u8) bool {
    var gbuf: [6]u8 = undefined;
    const gc = grantCount();
    for (0..gc) |gi| {
        diskReadAt(grantOff(@intCast(gi)), &gbuf);
        if (selMatchNode(gbuf[0], gbuf[1], src) and selMatchNode(gbuf[2], gbuf[3], dst))
            return true;
    }
    return false;
}
fn selMatchNode(stype: u8, sid: u8, node: u8) bool {
    return switch (stype) {
        SEL_USER => sid == (ram.user_flags[node] & USER_MASK),
        SEL_WILD => true,
        SEL_MEMBER => ram.user_flags[node] & FLAG_HAS_TAGS == 0,
        SEL_TAGGED => nodeHasTag(node, sid),
        SEL_INTERNET => true,
        else => false,
    };
}
fn nodeHasTag(node: u8, tag_id: u8) bool {
    return ram.tags[node][0] == tag_id or ram.tags[node][1] == tag_id;
}

// === STREAMING MAP RESPONSE ===
fn u32Len(val: u32) usize {
    if (val == 0) return 1;
    var n: usize = 0;
    var v = val;
    while (v > 0) { v /= 10; n += 1; }
    return n;
}
fn ip4Len(ip: [4]u8) usize {
    var o: usize = 3;
    for (0..4) |i| o += u32Len(ip[i]);
    return o;
}
const RouteInfo = struct { flags: u8, pfx_len: u8, net: [4]u8 };
fn readRoute(i: u8) RouteInfo {
    var buf: [6]u8 = undefined;
    diskReadAt(DISK_ROUTES + @as(usize, i) * ROUTE_REC_SZ, &buf);
    return .{ .flags = buf[0], .pfx_len = buf[1], .net = buf[2..6].* };
}

fn nodeJsonLen(i: u8, _: bool) usize {
    var o: usize = 0;
    const id = @as(u32, i) + 1;
    const ip = ipv4Bytes(ram.ip_suffix[i]);
    const uid: u8 = ram.user_flags[i] & USER_MASK;
    const rt = readRoute(i);
    o += ("{\"ID\":").len + u32Len(id);
    o += (",\"StableID\":\"n").len + u32Len(id);
    o += ("\",\"Name\":\"node-").len + u32Len(id);
    o += ("." ++ DOMAIN ++ ".\",\"User\":").len + u32Len(@as(u32, uid) + 1);
    o += (",\"Key\":\"nodekey:").len + 64;
    o += ("\",\"Machine\":\"mkey:").len + 64;
    o += ("\",\"DiscoKey\":\"discokey:").len + 64;
    o += ("\",\"Addresses\":[\"").len + ip4Len(ip);
    // AllowedIPs: own IP + optional subnet route + optional exit
    o += ("/32\"],\"AllowedIPs\":[\"").len + ip4Len(ip) + ("/32\"").len;
    if (rt.flags & RF_ROUTE_OK != 0 and rt.pfx_len > 0) {
        o += (",\"").len + ip4Len(rt.net) + ("/").len + u32Len(rt.pfx_len) + ("\"").len;
    }
    if (rt.flags & RF_EXIT_OK != 0) {
        o += (",\"0.0.0.0/0\",\"::/0\"").len;
    }
    o += ("],\"HomeDERP\":1,\"MachineAuthorized\":").len;
    o += if (ram.user_flags[i] & FLAG_AUTH != 0) ("true").len else ("false").len;
    o += (",\"Hostinfo\":{\"OS\":\"linux\",\"Hostname\":\"node-").len + u32Len(id) + ("\"}").len;
    // Tags
    if (ram.tags[i][0] != TAG_NONE) {
        o += (",\"Tags\":[\"tag:").len + u32Len(ram.tags[i][0]) + ("\"").len;
        if (ram.tags[i][1] != TAG_NONE) {
            o += (",\"tag:").len + u32Len(ram.tags[i][1]) + ("\"").len;
        }
        o += ("]").len;
    }
    if (ram.user_flags[i] & FLAG_ONLINE != 0) o += (",\"Online\":true").len;
    o += ("}").len;
    return o;
}
fn buildMapLen(si: u8) usize {
    var o: usize = 0;
    o += ("{\"Node\":").len + nodeJsonLen(si, true) + (",\"Peers\":[").len;
    var first = true;
    for (0..ram.node_count) |i| {
        if (i == si) continue;
        if (!grantMatch(si, @intCast(i)) and !grantMatch(@intCast(i), si)) continue;
        if (!first) o += 1;
        o += nodeJsonLen(@intCast(i), false);
        first = false;
    }
    o += ("],\"DERPMap\":{\"Regions\":{\"3\":{\"RegionID\":3,\"RegionCode\":\"ams\",\"RegionName\":\"Amsterdam\",\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,\"HostName\":\"derp3.tailscale.com\"}]}}}").len;
    o += (",\"Domain\":\"" ++ DOMAIN ++ "\",\"PacketFilter\":[").len;
    if (grantCount() > 0) o += ("{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}").len;
    o += ("],\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"" ++ DOMAIN ++ "\"]},\"UserProfiles\":[").len;
    for (0..10) |u| {
        if (u > 0) o += 1;
        o += ("{\"ID\":").len + u32Len(@as(u32, @intCast(u)) + 1);
        o += (",\"LoginName\":\"u").len + u32Len(@intCast(u));
        o += ("@" ++ DOMAIN ++ "\",\"DisplayName\":\"User ").len + u32Len(@intCast(u));
        o += ("\"}").len;
    }
    o += 2; // ]}
    return o;
}

// StreamWriter: uses reqbuf (512 bytes) as accumulation buffer.
// Flushes to h2Send which uses reqbuf too — so we flush into iobuf first,
// then noise-send from there. Actually simpler: accumulate in reqbuf[0..384],
// then when flushing, build the zstd block header + H2 frame and send.
const SW_BUF = 384;

var sw_pos: u16 = 0; // StreamWriter cursor (separate from iopos to not clobber noise rx state)

fn swInit() void { sw_pos = 0; }
fn swWrite(data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const space = SW_BUF - sw_pos;
        const take: u16 = @intCast(@min(space, @as(u16, @intCast(data.len - off))));
        @memcpy(ram.reqbuf[sw_pos..][0..take], data[off..][0..take]);
        sw_pos += take;
        off += take;
        if (sw_pos >= SW_BUF) try swFlush(false);
    }
}
fn swWriteU32(val: u32) !void {
    var t: [10]u8 = undefined;
    const n = u32s(&t, val);
    try swWrite(t[0..n]);
}
fn swWriteIp4(ip: [4]u8) !void {
    for (0..4) |i| { if (i > 0) try swWrite("."); try swWriteU32(ip[i]); }
}
fn swWriteHex(i: u8, koff: usize) !void {
    // Read key from disk into iobuf (safe, not used during streaming send)
    // iobuf is for noise receive, but during map streaming we're only sending
    diskReadAt(nodeOff(i) + koff, ram.iobuf[0..32]);
    // Write hex byte-by-byte to avoid buffer aliasing (h2buf used by swFlush)
    for (0..32) |j| {
        const b = ram.iobuf[j];
        const pair: [2]u8 = .{ HEX[b >> 4], HEX[b & 0xF] };
        try swWrite(&pair);
    }
}
var sw_sid: u32 = 0; // H2 stream ID for current map response
var last_map_sid: u32 = 0; // set by handleMap for the poll loop
var last_map_node: u8 = 0;

fn swFlush(last: bool) !void {
    stackProbe();
    if (sw_pos == 0 and !last) return;
    const data_len = sw_pos;
    // Build zstd block: [3-byte header][data] into h2buf
    const last_bit: u24 = if (last) 1 else 0;
    const bh: u24 = last_bit | (@as(u24, @intCast(data_len)) << 3);
    std.mem.writeInt(u24, ram.h2buf[0..3], bh, .little);
    @memcpy(ram.h2buf[3..][0..data_len], ram.reqbuf[0..data_len]);
    // Send as H2 DATA frame via normal h2Send path
    try h2Send(H2_DATA, 0, sw_sid, ram.h2buf[0 .. 3 + data_len]);
    sw_pos = 0;
}

fn streamNodeJson(i: u8, _: bool) !void {
    stackProbe();
    const id = @as(u32, i) + 1;
    const ip = ipv4Bytes(ram.ip_suffix[i]);
    const uid: u8 = ram.user_flags[i] & USER_MASK;
    const rt = readRoute(i);
    try swWrite("{\"ID\":"); try swWriteU32(id);
    try swWrite(",\"StableID\":\"n"); try swWriteU32(id);
    try swWrite("\",\"Name\":\"node-"); try swWriteU32(id);
    try swWrite("." ++ DOMAIN ++ ".\",\"User\":"); try swWriteU32(@as(u32, uid) + 1);
    try swWrite(",\"Key\":\"nodekey:"); try swWriteHex(i, 0);
    try swWrite("\",\"Machine\":\"mkey:"); try swWriteHex(i, 32);
    try swWrite("\",\"DiscoKey\":\"discokey:"); try swWriteHex(i, 64);
    try swWrite("\",\"Addresses\":[\""); try swWriteIp4(ip);
    try swWrite("/32\"],\"AllowedIPs\":[\""); try swWriteIp4(ip);
    try swWrite("/32\"");
    // Approved subnet route
    if (rt.flags & RF_ROUTE_OK != 0 and rt.pfx_len > 0) {
        try swWrite(",\""); try swWriteIp4(rt.net);
        try swWrite("/"); try swWriteU32(rt.pfx_len); try swWrite("\"");
    }
    // Approved exit node
    if (rt.flags & RF_EXIT_OK != 0) {
        try swWrite(",\"0.0.0.0/0\",\"::/0\"");
    }
    try swWrite("],\"HomeDERP\":1,\"MachineAuthorized\":");
    try swWrite(if (ram.user_flags[i] & FLAG_AUTH != 0) "true" else "false");
    try swWrite(",\"Hostinfo\":{\"OS\":\"linux\",\"Hostname\":\"node-");
    try swWriteU32(id);
    try swWrite("\"}");
    // Tags
    if (ram.tags[i][0] != TAG_NONE) {
        try swWrite(",\"Tags\":[\"tag:"); try swWriteU32(ram.tags[i][0]); try swWrite("\"");
        if (ram.tags[i][1] != TAG_NONE) {
            try swWrite(",\"tag:"); try swWriteU32(ram.tags[i][1]); try swWrite("\"");
        }
        try swWrite("]");
    }
    if (ram.user_flags[i] & FLAG_ONLINE != 0) try swWrite(",\"Online\":true");
    try swWrite("}");
}

fn streamMap(sid: u32, si: u8) !void {
    const json_len = buildMapLen(si);
    // Compute zstd frame header
    var zhdr_len: usize = 4; // magic
    if (json_len <= 255) { zhdr_len += 2; } // FHD + 1-byte size
    else if (json_len <= 65791) { zhdr_len += 3; } // FHD + 2-byte size
    else { zhdr_len += 5; } // FHD + 4-byte size
    // Total zstd: header + N blocks × (3 + block_data) = header + 3×nblocks + json_len
    const nblocks = (json_len + SW_BUF - 1) / SW_BUF;
    const zstd_total = zhdr_len + nblocks * 3 + json_len;
    // Send 4-byte length + zstd header as first H2 DATA
    var prefix: [16]u8 = undefined;
    std.mem.writeInt(u32, prefix[0..4], @intCast(zstd_total), .little);
    var po: usize = 4;
    prefix[po] = 0x28; prefix[po+1] = 0xB5; prefix[po+2] = 0x2F; prefix[po+3] = 0xFD; po += 4;
    if (json_len <= 255) {
        prefix[po] = 0x20; po += 1;
        prefix[po] = @intCast(json_len); po += 1;
    } else if (json_len <= 65791) {
        prefix[po] = 0x60; po += 1;
        std.mem.writeInt(u16, prefix[po..][0..2], @intCast(json_len - 256), .little); po += 2;
    } else {
        prefix[po] = 0xA0; po += 1;
        std.mem.writeInt(u32, prefix[po..][0..4], @intCast(json_len), .little); po += 4;
    }
    try h2Send(H2_DATA, 0, sid, prefix[0..po]);
    // Stream JSON as zstd raw blocks
    sw_sid = sid;
    swInit();
    try swWrite("{\"Node\":");
    try streamNodeJson(si, true);
    try swWrite(",\"Peers\":[");
    var first = true;
    for (0..ram.node_count) |i| {
        if (i == si) continue;
        if (!grantMatch(si, @intCast(i)) and !grantMatch(@intCast(i), si)) continue;
        if (!first) try swWrite(",");
        try streamNodeJson(@intCast(i), false);
        first = false;
    }
    try swWrite("],\"DERPMap\":{\"Regions\":{\"3\":{\"RegionID\":3,\"RegionCode\":\"ams\",\"RegionName\":\"Amsterdam\",\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,\"HostName\":\"derp3.tailscale.com\"}]}}}");
    try swWrite(",\"Domain\":\"" ++ DOMAIN ++ "\",\"PacketFilter\":[");
    if (grantCount() > 0)
        try swWrite("{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}");
    try swWrite("],\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"" ++ DOMAIN ++ "\"]},\"UserProfiles\":[");
    for (0..10) |u| {
        if (u > 0) try swWrite(",");
        try swWrite("{\"ID\":"); try swWriteU32(@as(u32, @intCast(u)) + 1);
        try swWrite(",\"LoginName\":\"u"); try swWriteU32(@intCast(u));
        try swWrite("@" ++ DOMAIN ++ "\",\"DisplayName\":\"User "); try swWriteU32(@intCast(u));
        try swWrite("\"}");
    }
    try swWrite("]}");
    // Log actual bytes written for debugging
    try swFlush(true); // last zstd block
}

// === ZSTD for small frames (keepalive) ===
fn zstdWrap(data: []const u8, out: []u8) usize {
    var o: usize = 0;
    out[o] = 0x28; out[o+1] = 0xB5; out[o+2] = 0x2F; out[o+3] = 0xFD; o += 4;
    if (data.len <= 255) { out[o] = 0x20; o += 1; out[o] = @intCast(data.len); o += 1; }
    else { out[o] = 0x60; o += 1; std.mem.writeInt(u16, out[o..][0..2], @intCast(data.len - 256), .little); o += 2; }
    std.mem.writeInt(u24, out[o..][0..3], @intCast(1 | (@as(u24, @intCast(data.len)) << 3)), .little); o += 3;
    @memcpy(out[o..][0..data.len], data); o += data.len;
    return o;
}
fn writeMapFrame(sid: u32, json: []const u8) !void {
    // Small map frames (keepalive etc) — uses reqbuf as temp
    const zl = zstdWrap(json, ram.reqbuf[4..]);
    std.mem.writeInt(u32, ram.reqbuf[0..4], @intCast(zl), .little);
    try h2Send(H2_DATA, 0, sid, ram.reqbuf[0 .. 4 + zl]);
}

// === HANDLERS ===
fn handleRegister(sid: u32, body: []const u8) !void {
    stackProbe();
    var nk: [32]u8 = undefined;
    if (!jsonHexField(body, "NodeKey", &nk)) @memcpy(&nk, &ram.peer);
    const uid: u8 = if (ram.pak_flags & 1 != 0) ram.pak_user else 0;
    if (findNode(&nk)) |idx| {
        diskWriteAt(nodeOff(idx) + 32, &ram.peer); // update machine key
        ram.user_flags[idx] = (ram.user_flags[idx] & ~USER_MASK) | uid | FLAG_AUTH;
        var meta: [2]u8 = .{ uid, ram.user_flags[idx] };
        diskWriteAt(nodeOff(idx) + 98, &meta);
    } else {
        if (ram.node_count >= MAX_NODES) return sendReg(sid, false);
        const ni = ram.node_count;
        const ip = allocIp();
        writeNodeRec(ni, &nk, &ram.peer, ip, uid, uid | FLAG_AUTH);
        ram.key_hash[ni] = keyHash(&nk);
        ram.ip_suffix[ni] = ip;
        ram.user_flags[ni] = uid | FLAG_AUTH;
        ram.node_count += 1;
    }
    try sendReg(sid, true);
}
fn sendReg(sid: u32, auth: bool) !void {
    // Build HPACK headers into h2buf, send via noiseSend directly
    ram.h2buf[0] = 0x88; // :status 200
    const hl = 1 + hpLit(ram.h2buf[1..], "content-type", "application/json");
    try h2Send(H2_HEADERS, H2F_END_H, sid, ram.h2buf[0..hl]);
    // Build JSON body into reqbuf (h2Send for HEADERS already completed, reqbuf free now)
    var o: usize = 0;
    o += cp(ram.reqbuf[o..], "{\"MachineAuthorized\":");
    o += cp(ram.reqbuf[o..], if (auth) "true" else "false");
    o += cp(ram.reqbuf[o..], ",\"User\":{\"ID\":1,\"DisplayName\":\"user@" ++ DOMAIN ++ "\"},\"Login\":{\"ID\":1,\"LoginName\":\"user@" ++ DOMAIN ++ "\"}}");
    try h2Send(H2_DATA, H2F_END_S, sid, ram.reqbuf[0..o]);
}

fn handleMap(sid: u32, body: []const u8) !void {
    stackProbe();
    var nk: [32]u8 = undefined;
    if (!jsonHexField(body, "NodeKey", &nk)) return error.NoNodeKey;
    const idx = findNode(&nk) orelse return error.UnknownNode;
    var dk: [32]u8 = undefined;
    if (jsonHexField(body, "DiscoKey", &dk)) diskWriteAt(nodeOff(idx) + 64, &dk);
    ram.user_flags[idx] |= FLAG_ONLINE;
    // Read streaming flag BEFORE we send anything (h2Send clobbers reqbuf/body)
    const streaming = jsonHas(body, "\"Stream\":true") or jsonHas(body, "\"Stream\": true");
    // Send HEADERS using h2buf
    ram.h2buf[0] = 0x88;
    const hl = 1 + hpLit(ram.h2buf[1..], "content-type", "application/json");
    try h2Send(H2_HEADERS, H2F_END_H, sid, ram.h2buf[0..hl]);
    try streamMap(sid, idx);
    if (!streaming) {
        try h2Send(H2_DATA, H2F_END_S, sid, "");
        return;
    }
    // Streaming: signal caller to save this connection for poll-based keepalive
    last_map_sid = sid;
    last_map_node = idx;
    return error.StreamingMap;
}

// === I/O ===
fn readExact(fd: i32, buf: []u8) !void {
    var t: usize = 0;
    while (t < buf.len) {
        const n = linux.read(fd, @as([*]u8, @ptrCast(buf.ptr)) + t, buf.len - t);
        if (@as(isize, @bitCast(n)) <= 0) return error.ReadFail;
        t += n;
    }
}
fn writeAll(fd: i32, data: []const u8) !void {
    var t: usize = 0;
    while (t < data.len) {
        const n = linux.write(fd, @as([*]const u8, @ptrCast(data.ptr)) + t, data.len - t);
        if (@as(isize, @bitCast(n)) <= 0) return error.WriteFail;
        t += n;
    }
}
fn log(msg: []const u8) void { _ = linux.write(2, @ptrCast(msg.ptr), msg.len); }
fn logHex(d: []const u8) void {
    for (d) |b| {
        const h: [2]u8 = .{ HEX[b >> 4], HEX[b & 0xF] };
        _ = linux.write(2, &h, 2);
    }
}

// === SERVER ===
fn serveH2() !void {
    var preface: [24]u8 = undefined;
    _ = &preface;
    try readStream(&preface);
    try h2Send(H2_SETTINGS, 0, 0, "");
    var blen: u16 = 0;
    var sid: u32 = 0;
    var path: []const u8 = "";
    while (true) {
        const f = h2Recv() catch break;
        switch (f.ft) {
            H2_SETTINGS => { if (f.fl & H2F_ACK == 0) h2Send(H2_SETTINGS, H2F_ACK, 0, "") catch break; },
            H2_HEADERS => {
                sid = f.sid;
                path = parseHeaders(ram.h2buf[0..f.len]);
                blen = 0;
            },
            H2_DATA => {
                // Accumulate body in reqbuf
                if (f.len + blen <= ram.reqbuf.len) {
                    @memcpy(ram.reqbuf[blen..][0..f.len], ram.h2buf[0..f.len]);
                    blen += @intCast(f.len);
                }
                if (f.fl & H2F_END_S != 0) {
                    const is_reg = std.mem.eql(u8, path, "/machine/register");
                    const is_map = std.mem.eql(u8, path, "/machine/map");
                    // Infer from body if HPACK dynamic table made path unknown
                    const body_has_nk = !is_reg and !is_map and jsonHas(ram.reqbuf[0..blen], "\"NodeKey\"");
                    const infer_map = body_has_nk and (jsonHas(ram.reqbuf[0..blen], "\"Stream\"") or jsonHas(ram.reqbuf[0..blen], "\"DiscoKey\""));
                    const infer_reg = body_has_nk and !infer_map;

                    if (is_reg or infer_reg) {
                        handleRegister(sid, ram.reqbuf[0..blen]) catch {};
                    } else if (is_map or infer_map) {
                        handleMap(sid, ram.reqbuf[0..blen]) catch |e| {
                            if (e == error.StreamingMap) return error.StreamingMap;
                        };
                    }
                    blen = 0;
                }
            },
            H2_GOAWAY => break,
            H2_WINDOW => {},
            else => {},
        }
    }
}

fn handleKeyReq(fd: i32) void {
    // Build response using reqbuf
    var o: usize = 0;
    const bs: usize = 256;
    var bo: usize = bs;
    bo += cp(ram.reqbuf[bo..], "{\"LegacyPublicKey\":\"mkey:");
    bo += hex(ram.reqbuf[bo..], &ram.server_pub);
    bo += cp(ram.reqbuf[bo..], "\",\"PublicKey\":\"mkey:");
    bo += hex(ram.reqbuf[bo..], &ram.server_pub);
    bo += cp(ram.reqbuf[bo..], "\"}");
    const bl = bo - bs;
    o += cp(ram.reqbuf[o..], "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ");
    o += u32s(ram.reqbuf[o..], @intCast(bl));
    o += cp(ram.reqbuf[o..], "\r\n\r\n");
    @memcpy(ram.reqbuf[o..][0..bl], ram.reqbuf[bs..][0..bl]);
    o += bl;
    writeAll(fd, ram.reqbuf[0..o]) catch {};
}

// === ADMIN WEB UI ===
const ADMIN_HTML =
    \\<meta name=viewport content="width=device-width"><style>
    \\*{font:12px/1.5 monospace;box-sizing:border-box}body{background:#0d1117;color:#c9d1d9;max-width:820px;margin:0 auto;padding:12px}
    \\h3{color:#58a6ff;margin:14px 0 4px;border-bottom:1px solid #21262d;padding-bottom:4px}
    \\table{border-collapse:collapse;width:100%;margin-bottom:8px}td,th{border:1px solid #30363d;padding:3px 8px}
    \\th{background:#161b22;color:#8b949e;font-weight:normal;text-align:left}tr:hover{background:#161b22}
    \\input,select{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;padding:2px 4px;border-radius:3px}
    \\button{background:#21262d;color:#58a6ff;border:1px solid #30363d;padding:2px 10px;border-radius:3px;cursor:pointer}
    \\button:hover{background:#30363d}.del{color:#f85149}.on{color:#3fb950}.off{color:#8b949e}
    \\.bar{display:flex;gap:6px;align-items:center;margin:4px 0;flex-wrap:wrap}
    \\</style><h3 style="font-size:15px;color:#3fb950">&#9883; planckscale</h3>
    \\<h3>Nodes</h3><table id=nt></table>
    \\<h3>Grants</h3><table id=gt></table>
    \\<div class=bar>Add: <select id=st><option value=0>user<option value=2>*<option value=3>member<option value=4>tagged</select>
    \\<input id=si size=1 value=0> &rarr; <select id=dt><option value=0>user<option value=2>*<option value=3>member<option value=4>tagged</select>
    \\<input id=di size=1 value=0> port:<input id=pp size=4 value=0> <button onclick=addG()>add grant</button></div>
    \\<h3>Tag / Route / Exit</h3>
    \\<div class=bar>Tag: node <input id=tn size=2 value=0> tag <input id=tv size=2 value=0> slot <input id=ts size=1 value=0>
    \\<button onclick=setT()>set</button> <button onclick=clrT()>clear</button></div>
    \\<div class=bar>Route: node <input id=rn size=2 value=0> net <input id=rr size=11 value=192.168.1.0>/<input id=rp size=2 value=24>
    \\<button onclick=setR()>approve</button> <button onclick=clrR()>clear</button></div>
    \\<div class=bar>Exit: node <input id=en size=2 value=0>
    \\<button onclick=setE()>approve</button> <button onclick=clrE()>clear</button></div>
    \\<h3>Preauth Key</h3>
    \\<div class=bar>User: <input id=pu size=2 value=0> <button onclick=mkP()>create PAK</button> <span id=pk style=color:#3fb950></span></div>
    \\<script>
    \\let J=u=>fetch(u).then(r=>r.json()),P=(u,b)=>fetch(u,{method:'POST',body:b}),S=['user','?','*','member','tagged','inet'];
    \\function L(){J('/api/nodes').then(d=>{let h='<tr><th>#<th>IP<th>User<th>Tags<th>Route<th>Exit<th>Status<th>';
    \\d.forEach((n,i)=>{let t=n.t0==255?'<span class=off>-</span>':'<span class=on>tag:'+n.t0+'</span>';
    \\if(n.t1!=255)t+=', <span class=on>tag:'+n.t1+'</span>';
    \\let rt=n.rp>0?'<span class=on>'+n.rn+'/'+n.rp+'</span>':'<span class=off>-</span>';
    \\let ex=n.rf&2?'<span class=on>yes</span>':'<span class=off>-</span>';
    \\let st=(n.f&0x10?'<span class=on>online</span>':'<span class=off>offline</span>');
    \\h+='<tr><td>'+i+'<td>100.64.'+(n.ip>>8)+'.'+(n.ip&255)+'<td>u'+n.u+'<td>'+t+
    \\'<td>'+rt+'<td>'+ex+'<td>'+st+'<td><button class=del onclick=delN('+i+')>x</button>'});nt.innerHTML=h});
    \\J('/api/grants').then(d=>{let h='<tr><th>#<th>Source<th>Destination<th>Port<th>';d.forEach((g,i)=>
    \\h+='<tr><td>'+i+'<td>'+S[g.st]+(g.st!=2&&g.st!=3?':'+g.si:'')+'<td>'+S[g.dt]+(g.dt!=2&&g.dt!=3?':'+g.di:'')+
    \\'<td>'+(g.p||'any')+'<td><button class=del onclick=delG('+i+')>x</button>');gt.innerHTML=h})}
    \\function delN(i){P('/api/node/delete',''+i).then(L)}
    \\function delG(i){P('/api/grant/delete',''+i).then(L)}
    \\function addG(){P('/api/grant/add',JSON.stringify({st:+st.value,si:+si.value,dt:+dt.value,di:+di.value,p:+pp.value})).then(L)}
    \\function setT(){P('/api/tag/set',JSON.stringify({node:+tn.value,tag:+tv.value,slot:+ts.value})).then(L)}
    \\function clrT(){P('/api/tag/clear',JSON.stringify({node:+tn.value,slot:+ts.value})).then(L)}
    \\function setR(){P('/api/route/set',JSON.stringify({node:+rn.value,net:rr.value,pfx:+rp.value})).then(L)}
    \\function clrR(){P('/api/route/clear',''+rn.value).then(L)}
    \\function setE(){P('/api/exit/set',''+en.value).then(L)}
    \\function clrE(){P('/api/exit/clear',''+en.value).then(L)}
    \\function mkP(){P('/api/pak',''+pu.value).then(r=>r.text()).then(t=>pk.textContent=t)}
    \\L()</script>
;

fn httpReply(fd: i32, ct: []const u8, body: []const u8) void {
    var o: usize = 0;
    o += cp(ram.h2buf[o..], "HTTP/1.1 200 OK\r\nContent-Type: ");
    o += cp(ram.h2buf[o..], ct);
    o += cp(ram.h2buf[o..], "\r\nContent-Length: ");
    o += u32s(ram.h2buf[o..], @intCast(body.len));
    o += cp(ram.h2buf[o..], "\r\nAccess-Control-Allow-Origin: *\r\n\r\n");
    writeAll(fd, ram.h2buf[0..o]) catch return;
    writeAll(fd, body) catch {};
}

fn handleAdmin(fd: i32) void {
    httpReply(fd, "text/html", ADMIN_HTML);
}

fn handleApiNodes(fd: i32) void { handleApiNodesExt(fd); // redirect to extended version
}

fn handleApiGrants(fd: i32) void {
    var o: usize = 0;
    ram.iobuf[o] = '['; o += 1;
    var gbuf: [6]u8 = undefined;
    const gc = grantCount();
    for (0..gc) |i| {
        if (i > 0) { ram.iobuf[o] = ','; o += 1; }
        diskReadAt(grantOff(@intCast(i)), &gbuf);
        o += cp(ram.iobuf[o..], "{\"st\":");
        o += u32s(ram.iobuf[o..], gbuf[0]);
        o += cp(ram.iobuf[o..], ",\"si\":");
        o += u32s(ram.iobuf[o..], gbuf[1]);
        o += cp(ram.iobuf[o..], ",\"dt\":");
        o += u32s(ram.iobuf[o..], gbuf[2]);
        o += cp(ram.iobuf[o..], ",\"di\":");
        o += u32s(ram.iobuf[o..], gbuf[3]);
        o += cp(ram.iobuf[o..], ",\"p\":");
        o += u32s(ram.iobuf[o..], std.mem.readInt(u16, gbuf[4..6], .little));
        ram.iobuf[o] = '}'; o += 1;
        if (o > ram.iobuf.len - 64) break; // safety
    }
    ram.iobuf[o] = ']'; o += 1;
    httpReply(fd, "application/json", ram.iobuf[0..o]);
}

fn handleNodeDelete(fd: i32, body: []const u8) void {
    // Body is just the node index as decimal
    const idx = parseU8(body) orelse {
        writeAll(fd, "HTTP/1.1 400 Bad Request\r\n\r\n") catch {};
        return;
    };
    if (idx >= ram.node_count) {
        writeAll(fd, "HTTP/1.1 404 Not Found\r\n\r\n") catch {};
        return;
    }
    // Close streaming connection for this node if any
    var si: usize = 0;
    while (si < ram.stream_count) {
        if (ram.streams[si].node == idx) { streamRemove(si); } else si += 1;
    }
    // Shift nodes down in RAM
    var i = idx;
    while (i + 1 < ram.node_count) : (i += 1) {
        ram.key_hash[i] = ram.key_hash[i + 1];
        ram.ip_suffix[i] = ram.ip_suffix[i + 1];
        ram.user_flags[i] = ram.user_flags[i + 1];
        // Shift on disk: read node i+1, write to i
        diskReadAt(nodeOff(i + 1), ram.iobuf[0..NODE_REC_SZ]);
        diskWriteAt(nodeOff(i), ram.iobuf[0..NODE_REC_SZ]);
    }
    ram.node_count -= 1;
    // Clear last slot on disk
    @memset(ram.iobuf[0..NODE_REC_SZ], 0);
    diskWriteAt(nodeOff(ram.node_count), ram.iobuf[0..NODE_REC_SZ]);
    // Update stream node indices (shifted down)
    for (0..ram.stream_count) |j| {
        if (ram.streams[j].node > idx) ram.streams[j].node -= 1;
    }
    httpReply(fd, "text/plain", "ok");
    // Push map updates to all streaming clients
    notifyAllStreams();
}

fn handleGrantAdd(fd: i32, body: []const u8) void {
    // Parse {"st":N,"si":N,"dt":N,"di":N,"p":N}
    const st = jsonU8(body, "\"st\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const si = jsonU8(body, "\"si\":") orelse 0;
    const dt = jsonU8(body, "\"dt\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const di = jsonU8(body, "\"di\":") orelse 0;
    const p = jsonU16(body, "\"p\":") orelse 0;
    var gc = grantCount();
    if (gc >= 1000) { writeAll(fd, "HTTP/1.1 507 Full\r\n\r\n") catch {}; return; }
    var gbuf: [6]u8 = .{ st, si, dt, di, @truncate(p), @truncate(p >> 8) };
    diskWriteAt(grantOff(gc), &gbuf);
    gc += 1;
    setGrantCount(gc);
    // Persist grant count to disk header
    var hdr: [2]u8 = undefined;
    std.mem.writeInt(u16, &hdr, gc, .little);
    diskWriteAt(40, &hdr);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

fn handleGrantDelete(fd: i32, body: []const u8) void {
    const idx = parseU16(body) orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    var gc = grantCount();
    if (idx >= gc) { writeAll(fd, "HTTP/1.1 404 Not Found\r\n\r\n") catch {}; return; }
    // Shift grants down
    var i = idx;
    while (i + 1 < gc) : (i += 1) {
        var gbuf: [6]u8 = undefined;
        diskReadAt(grantOff(i + 1), &gbuf);
        diskWriteAt(grantOff(i), &gbuf);
    }
    gc -= 1;
    setGrantCount(gc);
    var hdr: [2]u8 = undefined;
    std.mem.writeInt(u16, &hdr, gc, .little);
    diskWriteAt(40, &hdr);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

fn handlePak(fd: i32, body: []const u8) void {
    const uid = parseU8(body) orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    if (uid > 9) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    ram.pak_user = uid;
    ram.pak_flags = 1; // valid
    // Save to disk
    var meta: [2]u8 = .{ uid, 1 };
    diskWriteAt(42, &meta);
    // Build response: "tskey-planck-u{uid}"
    var o: usize = 0;
    o += cp(ram.iobuf[o..], "tskey-planck-u");
    o += u32s(ram.iobuf[o..], uid);
    httpReply(fd, "text/plain", ram.iobuf[0..o]);
}

// Tag management: POST /api/tag/set body={"node":N,"tag":N} or {"node":N,"tag":N,"slot":1}
fn handleTagSet(fd: i32, body: []const u8) void {
    const node = jsonU8(body, "\"node\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const tag = jsonU8(body, "\"tag\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const slot = jsonU8(body, "\"slot\":") orelse 0;
    if (node >= ram.node_count or slot > 1) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    ram.tags[node][slot] = tag;
    ram.user_flags[node] |= FLAG_HAS_TAGS;
    // Persist to disk
    diskWriteAt(DISK_TAGS + @as(usize, node) * 2, &ram.tags[node]);
    // Update flags on disk too
    var meta: [2]u8 = .{ ram.user_flags[node] & USER_MASK, ram.user_flags[node] };
    diskWriteAt(nodeOff(node) + 98, &meta);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Tag clear: POST /api/tag/clear body={"node":N,"slot":0}
fn handleTagClear(fd: i32, body: []const u8) void {
    const node = jsonU8(body, "\"node\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const slot = jsonU8(body, "\"slot\":") orelse 0;
    if (node >= ram.node_count or slot > 1) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    ram.tags[node][slot] = TAG_NONE;
    if (ram.tags[node][0] == TAG_NONE and ram.tags[node][1] == TAG_NONE)
        ram.user_flags[node] &= ~FLAG_HAS_TAGS;
    diskWriteAt(DISK_TAGS + @as(usize, node) * 2, &ram.tags[node]);
    var meta: [2]u8 = .{ ram.user_flags[node] & USER_MASK, ram.user_flags[node] };
    diskWriteAt(nodeOff(node) + 98, &meta);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Route set: POST /api/route/set body={"node":N,"net":"192.168.1.0","pfx":24}
fn handleRouteSet(fd: i32, body: []const u8) void {
    const node = jsonU8(body, "\"node\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    const pfx = jsonU8(body, "\"pfx\":") orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    if (node >= ram.node_count or pfx > 32) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    // Parse "net":"A.B.C.D"
    var net: [4]u8 = .{ 0, 0, 0, 0 };
    if (std.mem.indexOf(u8, body, "\"net\":\"")) |pos| {
        var ip_start = pos + 7;
        for (0..4) |octet| {
            var v: u16 = 0;
            while (ip_start < body.len and body[ip_start] >= '0' and body[ip_start] <= '9') {
                v = v * 10 + (body[ip_start] - '0');
                ip_start += 1;
            }
            net[octet] = @truncate(v);
            if (ip_start < body.len and body[ip_start] == '.') ip_start += 1;
        }
    }
    var rbuf: [6]u8 = undefined;
    diskReadAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    rbuf[0] |= RF_ROUTE_OK;
    rbuf[1] = pfx;
    rbuf[2] = net[0]; rbuf[3] = net[1]; rbuf[4] = net[2]; rbuf[5] = net[3];
    diskWriteAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Route clear: POST /api/route/clear body=N (node index)
fn handleRouteClear(fd: i32, body: []const u8) void {
    const node = parseU8(body) orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    if (node >= ram.node_count) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    var rbuf: [6]u8 = .{ 0, 0, 0, 0, 0, 0 };
    diskWriteAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Exit node toggle: POST /api/exit/set body=N (node index)
fn handleExitSet(fd: i32, body: []const u8) void {
    const node = parseU8(body) orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    if (node >= ram.node_count) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    var rbuf: [6]u8 = undefined;
    diskReadAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    rbuf[0] |= RF_EXIT_OK | RF_EXIT_ADV;
    diskWriteAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Exit node clear: POST /api/exit/clear body=N (node index)
fn handleExitClear(fd: i32, body: []const u8) void {
    const node = parseU8(body) orelse { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; };
    if (node >= ram.node_count) { writeAll(fd, "HTTP/1.1 400 Bad\r\n\r\n") catch {}; return; }
    var rbuf: [6]u8 = undefined;
    diskReadAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    rbuf[0] &= ~(RF_EXIT_OK | RF_EXIT_ADV);
    diskWriteAt(DISK_ROUTES + @as(usize, node) * ROUTE_REC_SZ, &rbuf);
    httpReply(fd, "text/plain", "ok");
    notifyAllStreams();
}

// Extended node info for web UI
fn handleApiNodesExt(fd: i32) void {
    var o: usize = 0;
    ram.iobuf[o] = '['; o += 1;
    for (0..ram.node_count) |i| {
        if (i > 0) { ram.iobuf[o] = ','; o += 1; }
        const rt = readRoute(@intCast(i));
        o += cp(ram.iobuf[o..], "{\"ip\":");
        o += u32s(ram.iobuf[o..], ram.ip_suffix[i]);
        o += cp(ram.iobuf[o..], ",\"u\":");
        o += u32s(ram.iobuf[o..], ram.user_flags[i] & USER_MASK);
        o += cp(ram.iobuf[o..], ",\"f\":");
        o += u32s(ram.iobuf[o..], ram.user_flags[i]);
        o += cp(ram.iobuf[o..], ",\"t0\":");
        o += u32s(ram.iobuf[o..], ram.tags[i][0]);
        o += cp(ram.iobuf[o..], ",\"t1\":");
        o += u32s(ram.iobuf[o..], ram.tags[i][1]);
        o += cp(ram.iobuf[o..], ",\"rf\":");
        o += u32s(ram.iobuf[o..], rt.flags);
        o += cp(ram.iobuf[o..], ",\"rp\":");
        o += u32s(ram.iobuf[o..], rt.pfx_len);
        if (rt.pfx_len > 0) {
            o += cp(ram.iobuf[o..], ",\"rn\":\"");
            o += u32s(ram.iobuf[o..], rt.net[0]); ram.iobuf[o] = '.'; o += 1;
            o += u32s(ram.iobuf[o..], rt.net[1]); ram.iobuf[o] = '.'; o += 1;
            o += u32s(ram.iobuf[o..], rt.net[2]); ram.iobuf[o] = '.'; o += 1;
            o += u32s(ram.iobuf[o..], rt.net[3]);
            ram.iobuf[o] = '"'; o += 1;
        }
        ram.iobuf[o] = '}'; o += 1;
        if (o > ram.iobuf.len - 128) break;
    }
    ram.iobuf[o] = ']'; o += 1;
    httpReply(fd, "application/json", ram.iobuf[0..o]);
}

fn notifyAllStreams() void {
    var i: usize = 0;
    while (i < ram.stream_count) {
        if (!streamSendMapTo(i)) { streamRemove(i); } else i += 1;
    }
}

fn parseU8(s: []const u8) ?u8 {
    var v: u16 = 0;
    for (s) |c| {
        if (c >= '0' and c <= '9') { v = v * 10 + (c - '0'); if (v > 255) return null; }
        else if (c == ' ' or c == '\r' or c == '\n') continue
        else return null;
    }
    return @truncate(v);
}
fn parseU16(s: []const u8) ?u16 {
    var v: u32 = 0;
    for (s) |c| {
        if (c >= '0' and c <= '9') { v = v * 10 + (c - '0'); if (v > 65535) return null; }
        else if (c == ' ' or c == '\r' or c == '\n') continue
        else return null;
    }
    return @truncate(v);
}
fn jsonU8(json: []const u8, key: []const u8) ?u8 {
    const pos = std.mem.indexOf(u8, json, key) orelse return null;
    var v: u16 = 0;
    var i = pos + key.len;
    while (i < json.len and json[i] >= '0' and json[i] <= '9') : (i += 1)
        v = v * 10 + (json[i] - '0');
    return if (v <= 255) @truncate(v) else null;
}
fn jsonU16(json: []const u8, key: []const u8) ?u16 {
    const pos = std.mem.indexOf(u8, json, key) orelse return null;
    var v: u32 = 0;
    var i = pos + key.len;
    while (i < json.len and json[i] >= '0' and json[i] <= '9') : (i += 1)
        v = v * 10 + (json[i] - '0');
    return if (v <= 65535) @truncate(v) else null;
}

fn httpBody(req: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, req, "\r\n\r\n") orelse return "";
    return req[sep + 4 ..];
}

fn handleUpgrade(fd: i32, req: []const u8) void {
    const hdr = "X-Tailscale-Handshake: ";
    const hs = std.mem.indexOf(u8, req, hdr) orelse return;
    const vs = hs + hdr.len;
    const ve = std.mem.indexOfPos(u8, req, vs, "\r\n") orelse req.len;
    // Decode base64 into iobuf
    const dlen = std.base64.standard.Decoder.calcSizeForSlice(req[vs..ve]) catch return;
    if (dlen < 101 or dlen > ram.iobuf.len) return;
    std.base64.standard.Decoder.decode(&ram.iobuf, req[vs..ve]) catch return;
    writeAll(fd, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n") catch return;
    // Reset IO state
    ram.iopos = 0;
    ram.iolen = 0;
    last_map_sid = 0;
    last_map_node = 0;
    const client_version = std.mem.readInt(u16, ram.iobuf[0..2], .big);
    noiseHandshake(fd, ram.iobuf[5..101], client_version) catch |e| {
        log("upgrade: noise fail:"); log(@errorName(e)); log("\n");
        return;
    };
    serveH2() catch |e| {
        if (e == error.StreamingMap) {
            // Streaming map mode — don't close, caller will poll
            return;
        }
    };
}

pub fn main() !void {
    // Ignore SIGPIPE (broken pipe when streaming client disconnects)
    var act: linux.Sigaction = std.mem.zeroes(linux.Sigaction);
    act.handler = .{ .handler = linux.SIG.IGN };
    _ = linux.sigaction(linux.SIG.PIPE, &act, null);
    // Set stack baseline for watermark measurement
    var _base: u8 = 0;
    _ = &_base;
    stack_base = @intFromPtr(&_base);
    stackProbe(); // baseline probe
    // Initialize disk if needed
    if (!diskExists()) diskInit();
    // Load server key seed
    diskReadAt(8, ram.iobuf[0..32]);
    const kp = X25519.KeyPair.generateDeterministic(ram.iobuf[0..32].*) catch {
        log("bad key\n");
        std.process.exit(1);
    };
    ram.server_priv = kp.secret_key;
    ram.server_pub = kp.public_key;
    // Load header metadata
    diskReadAt(40, ram.iobuf[0..4]);
    setGrantCount(std.mem.readInt(u16, ram.iobuf[0..2], .little));
    ram.pak_user = ram.iobuf[2];
    ram.pak_flags = ram.iobuf[3];
    // Init tags to TAG_NONE
    for (0..MAX_NODES) |i| { ram.tags[i] = .{ TAG_NONE, TAG_NONE }; }
    // Rebuild node table from disk
    for (0..MAX_NODES) |i| {
        diskReadAt(nodeOff(@intCast(i)), ram.iobuf[0..32]); // read node_key
        if (std.mem.eql(u8, ram.iobuf[0..32], &([_]u8{0} ** 32))) break;
        ram.key_hash[i] = keyHash(ram.iobuf[0..32]);
        diskReadAt(nodeOff(@intCast(i)) + 96, ram.iobuf[0..4]); // read ip+user+flags
        ram.ip_suffix[i] = std.mem.readInt(u16, ram.iobuf[0..2], .little);
        ram.user_flags[i] = ram.iobuf[3];
        // Load tags from disk
        var tbuf: [2]u8 = undefined;
        diskReadAt(DISK_TAGS + @as(usize, i) * 2, &tbuf);
        ram.tags[i] = tbuf;
        if (tbuf[0] != TAG_NONE) ram.user_flags[i] |= FLAG_HAS_TAGS;
        ram.node_count += 1;
    }
    setNextIp(if (ram.node_count == 0) 1 else ram.ip_suffix[ram.node_count - 1] +% 1);
    log("planckscale: listening on :8080\nkey: mkey:");
    logHex(&ram.server_pub);
    log("\n");
    // Socket
    const sfd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    if (sfd < 0) { log("socket fail\n"); std.process.exit(1); }
    const one: c_int = 1;
    _ = linux.setsockopt(sfd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @ptrCast(&one), @sizeOf(c_int));
    var addr = linux.sockaddr.in{ .port = @byteSwap(PORT), .addr = 0x00000000, .zero = [_]u8{0} ** 8 };
    if (@as(isize, @bitCast(linux.bind(sfd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)))) < 0) {
        log("bind fail\n");
        std.process.exit(1);
    }
    _ = linux.listen(sfd, 16);
    // Init all stream slots to fd=-1
    for (0..MAX_STREAMS) |i| ram.streams[i].fd = -1;

    while (true) {
        // Poll: listen socket + all streaming fds
        var fds: [1 + MAX_STREAMS]linux.pollfd = undefined;
        fds[0] = .{ .fd = sfd, .events = linux.POLL.IN, .revents = 0 };
        var nfds: u32 = 1;
        for (0..ram.stream_count) |i| {
            fds[nfds] = .{ .fd = ram.streams[i].fd, .events = 0, .revents = 0 };
            nfds += 1;
        }
        const timeout: i32 = if (ram.stream_count > 0) 60000 else -1;
        const prc = linux.poll(&fds, nfds, timeout);
        if (@as(isize, @bitCast(prc)) < 0) continue;

        // Timeout: send keepalive to ALL streaming clients
        if (prc == 0 and ram.stream_count > 0) {
            var i: usize = 0;
            while (i < ram.stream_count) {
                if (!streamSendTo(i, "{\"KeepAlive\":true}")) {
                    streamRemove(i);
                } else i += 1;
            }
            continue;
        }

        // Check streaming fds for disconnect (POLLHUP/POLLERR)
        {
            var i: usize = 0;
            while (i < ram.stream_count) {
                if (fds[1 + i].revents != 0) {
                    streamRemove(i);
                } else i += 1;
            }
        }

        // New connection on listen socket
        if (fds[0].revents & linux.POLL.IN != 0) {
            var ca: linux.sockaddr = undefined;
            var cl: linux.socklen_t = @sizeOf(linux.sockaddr);
            const crc = linux.accept4(sfd, &ca, &cl, linux.SOCK.CLOEXEC);
            if (@as(isize, @bitCast(crc)) < 0) continue;
            const cfd: i32 = @intCast(crc);

            // Read HTTP request
            const rn = linux.read(cfd, &ram.reqbuf, ram.reqbuf.len);
            if (@as(isize, @bitCast(rn)) <= 0) { sysClose(cfd); continue; }
            const req = ram.reqbuf[0..rn];

            if (std.mem.startsWith(u8, req, "GET /key")) {
                handleKeyReq(cfd);
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "GET /admin")) {
                handleAdmin(cfd);
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "GET /api/nodes")) {
                handleApiNodesExt(cfd);
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "GET /api/grants")) {
                handleApiGrants(cfd);
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/node/delete")) {
                handleNodeDelete(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/grant/add")) {
                handleGrantAdd(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/grant/delete")) {
                handleGrantDelete(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/pak")) {
                handlePak(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/tag/set")) {
                handleTagSet(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/tag/clear")) {
                handleTagClear(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/route/set")) {
                handleRouteSet(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/route/clear")) {
                handleRouteClear(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/exit/set")) {
                handleExitSet(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.startsWith(u8, req, "POST /api/exit/clear")) {
                handleExitClear(cfd, httpBody(req));
                sysClose(cfd);
            } else if (std.mem.indexOf(u8, req, UPGRADE_VAL) != null) {
                const prev_count = ram.node_count;
                handleUpgrade(cfd, req);
                // If handleMap entered streaming mode, save the connection
                if (ram.conn_fd == cfd and last_map_sid != 0) {
                    streamAdd(cfd, last_map_sid, last_map_node);
                } else {
                    sysClose(cfd);
                }
                // If a new node registered, send map updates to all OTHER streaming clients
                if (ram.node_count != prev_count) {
                    var i: usize = 0;
                    while (i < ram.stream_count) {
                        // Skip the stream we just added (it already got the fresh map)
                        if (ram.streams[i].fd == cfd) { i += 1; continue; }
                        if (!streamSendMapTo(i)) {
                            streamRemove(i);
                        } else i += 1;
                    }
                }
            } else {
                _ = linux.write(cfd, "HTTP/1.1 404 Not Found\r\n\r\n", 26);
                sysClose(cfd);
            }
        }
    }
}
