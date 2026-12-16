#!/usr/bin/env python3
"""nanokvm_cli: drive a Sipeed NanoKVM without a browser (screenshot, keyboard, mouse).

Written against the newer NanoKVM firmware lineage (image v1.x / application 0.2.x) whose web UI
streams H.264 over a WebSocket and sends input as "InputRouter" frames. On that firmware the
MJPEG endpoint and /hid/paste used by older clients are not available.

Configuration (environment variables):
  NANOKVM_HOST          host or IP of the NanoKVM (required)
  NANOKVM_USER          login name (default: admin)
  NANOKVM_PASSWORD      password; or NANOKVM_PASSWORD_FILE; or you are prompted
  NANOKVM_FINGERPRINT   SHA-256 fingerprint of the device's TLS certificate (hex, colons optional).
                        Get it with `fingerprint` and compare it out of band before trusting it.

Commands:
  fingerprint                 print the device TLS certificate fingerprint (sends no credentials)
  info                        device info
  mcp-key [--regenerate] [--key-file PATH]
                              store the device MCP API key in the macOS login Keychain (or a 0600 file);
                              --regenerate issues a new key first (the old one stops working)
                              (service nanokvm-mcp-HOST, read by nanokvm_mcp_bridge.py); not printed
  iso URL SHA256              NanoKVM-Go: device downloads the ISO (sha256 checked), mounts it as CD-ROM
  iso /data/X.iso | list | status | eject
  iso upload SRC SHA256       push a local file or http(s) URL to the device in 8 MiB chunks, then mount it;
                              needs no SSH and no download allowlist (LAN sources the device refuses)
  iso ensure /data/X.iso      mount it only if it is not mounted (the device can drop the CD on its own)
  mcp tools [--full] | mcp TOOL [JSON] [OUT]   call a device MCP tool via the bridge (MCP key only, no login)
  shot [OUT.jpg]              screenshot, scaled to 1920x1080
  type "text"                 type US-layout ASCII via HID key events
  key ctrl+alt+delete         one key combination
  seq down*5 tab enter        several keys, each optionally repeated with *N
  click X Y [right] [dbl]     click at pixel X,Y of the 1920x1080 screenshot frame
  move X Y | scroll DY
"""
import asyncio
import getpass
import hashlib
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

W, H = 1920, 1080
MODS = {"ctrl": 0x01, "shift": 0x02, "alt": 0x04, "win": 0x08, "meta": 0x08}
NAMED = {"enter": 0x28, "esc": 0x29, "bksp": 0x2A, "tab": 0x2B, "space": 0x2C, "del": 0x4C,
         "right": 0x4F, "left": 0x50, "down": 0x51, "up": 0x52, "home": 0x4A, "end": 0x4D,
         "pgup": 0x4B, "pgdn": 0x4E}
PLAIN_SYM = {"-": 0x2D, "=": 0x2E, "[": 0x2F, "]": 0x30, "\\": 0x31, ";": 0x33, "'": 0x34,
             "`": 0x35, ",": 0x36, ".": 0x37, "/": 0x38}
SHIFT_SYM = dict(zip('!@#$%^&*()_+{}|:"~<>?', "1234567890-=[]\\;'`,./"))


def keycode(name):
    n = name.lower()
    if n in NAMED:
        return NAMED[n]
    if len(n) == 1 and n.isalpha():
        return 0x04 + ord(n) - 97
    if len(n) == 1 and n.isdigit():
        return 0x27 if n == "0" else 0x1E + int(n) - 1
    if n[0] == "f" and n[1:].isdigit() and 1 <= int(n[1:]) <= 12:
        return 0x3A + int(n[1:]) - 1
    raise SystemExit(f"unknown key: {name}")


def parse_combo(combo):
    parts = combo.split("+")
    mod = 0
    for p in parts[:-1]:
        mod |= MODS[p.lower()]
    last = parts[-1].lower()
    if last in MODS:
        return MODS[last] | mod, 0
    return mod, keycode(last)


def need(var):
    value = os.environ.get(var)
    if not value:
        raise SystemExit(f"{var} is not set")
    return value


def get_password():
    if os.environ.get("NANOKVM_PASSWORD"):
        return os.environ["NANOKVM_PASSWORD"]
    if os.environ.get("NANOKVM_PASSWORD_FILE"):
        with open(os.environ["NANOKVM_PASSWORD_FILE"], encoding="utf-8") as f:
            return f.read().rstrip("\r\n")
    return getpass.getpass("NanoKVM password: ")


def fetch_fingerprint(host, port=443):
    """TLS handshake only; no credentials are sent. Returns the SHA-256 of the DER certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as raw, ctx.wrap_socket(raw) as tls:
        return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest().upper()


async def fetch_mcp_key(client, host, regenerate=False):
    """Read (or, with regenerate, issue a new) device MCP API key, the way the web UI does.

    NanoKVM-Go (Settings > AI): POST /api/ai/mcp/key, or /api/ai/mcp/key/regenerate, with the
    session cookie, a same-origin Origin header (CSRF check) and no body; the answer is
    {"code": 0, "data": {"mcpApiKey": ...}}. code -3 means the device wants a two-factor
    challenge first, which is not handled here. Regenerating invalidates the old key at once.
    """
    origin = f"https://{host}"
    if regenerate:
        # The regenerate answer carries only mcpApiKeyMasked; read the new key afterwards.
        data = await ui_post(client, origin, "/ai/mcp/key/regenerate")
        if "mcpApiKeyMasked" not in data and "mcpApiKey" not in data:
            raise SystemExit(f"regenerate: unexpected answer, data fields {sorted(data)}")
        print("issued a new MCP API key; the previous key no longer works")
    data = await ui_post(client, origin, "/ai/mcp/key")
    key = data.get("mcpApiKey")
    if not isinstance(key, str) or not key:
        raise SystemExit(f"POST /api/ai/mcp/key: data fields {sorted(data)}; no MCP API key")
    return key


async def ui_post(client, origin, path, body=None, method="POST"):
    """Call the API like the web UI (cookie, same-origin Origin); return the data dict."""
    kwargs = {"json": body} if body is not None else {}
    async with client._session.request(
            method, path, headers={"Origin": origin, "Referer": origin + "/"}, **kwargs) as rsp:
        status = rsp.status
        try:
            body = await rsp.json(content_type=None)
        except Exception:
            body = None
    if not isinstance(body, dict):
        raise SystemExit(f"POST /api{path}: HTTP {status}, not a JSON envelope")
    code, msg, data = body.get("code"), body.get("msg"), body.get("data")
    if code == -3:
        raise SystemExit("the device wants a two-factor challenge; copy the key from "
                         "Settings > AI and store it with `security add-generic-password`")
    if code != 0:
        raise SystemExit(f"{method} /api{path}: HTTP {status}, code {code}, msg {msg!r}")
    return data if isinstance(data, dict) else {}


def iso_name(url):
    """File name of a download URL without its query: signed links (Red Hat CDN ?_auth_=...) carry one."""
    from urllib.parse import unquote, urlsplit
    return unquote(urlsplit(url).path.rsplit("/", 1)[-1])


def iso_matches(path, name):
    """True if a file on the device is that download, whether or not the device kept the query."""
    base = path.rsplit("/", 1)[-1]
    return base == name or base.startswith(name + "?")


UPLOAD_CHUNK = 8 << 20  # NanoKVM-Go accepts exactly this chunkSize


async def upload_chunks(src):
    """Yield (total_size, chunk) from a local path or an http(s) URL, 8 MiB at a time."""
    if src.startswith(("http://", "https://")):
        import aiohttp
        timeout = aiohttp.ClientTimeout(total=None, sock_read=120)
        async with aiohttp.ClientSession(timeout=timeout) as s, s.get(src) as r:
            r.raise_for_status()
            total = r.content_length
            if not total:
                raise SystemExit(f"{src}: the server sent no Content-Length")
            while True:
                try:
                    chunk = await r.content.readexactly(UPLOAD_CHUNK)
                except asyncio.IncompleteReadError as e:
                    chunk = e.partial
                if not chunk:
                    return
                yield total, chunk
                if len(chunk) < UPLOAD_CHUNK:
                    return
    else:
        total = os.path.getsize(src)
        with open(src, "rb") as f:
            while chunk := f.read(UPLOAD_CHUNK):
                yield total, chunk


async def iso_upload(client, origin, src, sha):
    """Upload an image through the web UI's chunked endpoint; returns its name on the device."""
    import secrets
    from aiohttp import ClientTimeout
    chunk_timeout = ClientTimeout(total=300)
    name = iso_name(src)
    if not name.lower().endswith((".iso", ".img")) or name.startswith("."):
        raise SystemExit(f"{name}: the device takes only .iso or .img names")
    upload_id = secrets.token_hex(16)
    sent, index, started, last_pct = 0, 0, time.time(), -1
    async for total, chunk in upload_chunks(src):
        count = (total + UPLOAD_CHUNK - 1) // UPLOAD_CHUNK
        params = {"uploadId": upload_id, "filename": name, "chunkSize": str(UPLOAD_CHUNK),
                  "chunkIndex": str(index), "totalChunks": str(count), "sha256": sha}
        for attempt in range(6):
            try:
                async with client._session.request(
                        "POST", "/storage/image/upload", params=params, data=chunk, timeout=chunk_timeout,
                        headers={"Origin": origin, "Referer": origin + "/",
                                 "Content-Type": "application/octet-stream"}) as rsp:
                    body = await rsp.json(content_type=None)
                    status = rsp.status
            except Exception as e:  # network hiccup: send the same chunk again
                body, status = {"code": None, "msg": repr(e)}, None
            code = body.get("code") if isinstance(body, dict) else None
            if code == 0:
                break
            msg = body.get("msg") if isinstance(body, dict) else body
            if attempt == 5 or code not in (None, -7):
                raise SystemExit(f"upload chunk {index + 1}/{count}: HTTP {status}, code {code}, msg {msg!r}")
            await asyncio.sleep(2 * (attempt + 1))
        sent += len(chunk)
        index += 1
        pct = sent * 100 // total
        if pct != last_pct:
            rate = sent / max(time.time() - started, 1e-6) / 1e6
            print(f"uploaded {pct}% ({sent >> 20}/{total >> 20} MiB, {rate:.0f} MB/s)", flush=True)
            last_pct = pct
    if index == 0:
        raise SystemExit(f"{src}: empty")
    return name


async def iso(client, host, opts):
    """NanoKVM-Go virtual media: device downloads URL (sha256 checked by the device), mounts it as CD.

    iso URL SHA256    download (if not already on the device) and mount read-only as a CD-ROM
    iso /data/X.iso   mount an image already on the device
    iso ensure /data/X.iso   same, but only if it is not mounted already; exits 3 after a remount
    iso list | status | eject
    """
    origin = f"https://{host}"
    if opts[:1] == ["list"]:
        for f in (await ui_post(client, origin, "/storage/image", method="GET")).get("files") or []:
            print(f)
        return
    if opts[:1] == ["status"]:
        m = await ui_post(client, origin, "/storage/image/mounted", method="GET")
        d = await ui_post(client, origin, "/storage/download/image/status", method="GET")
        print(f"mounted: {m.get('file') or '-'} cdrom={m.get('cdrom')} readOnly={m.get('readOnly')}")
        print(f"download: {d.get('status')} {d.get('file') or ''} {d.get('percentage') or ''}")
        if not m.get("file"):
            print("nothing mounted: the target sees no virtual CD (it may have been dropped)", file=sys.stderr)
        return
    if opts[:1] == ["ensure"]:
        if len(opts) != 2 or not opts[1].startswith("/data/"):
            raise SystemExit("usage: iso ensure /data/X.iso")
        m = await ui_post(client, origin, "/storage/image/mounted", method="GET")
        if m.get("file") == opts[1] and m.get("cdrom"):
            print(f"{opts[1]} is mounted as CD-ROM")
            return
        was = m.get("file") or "nothing"
        await ui_post(client, origin, "/storage/image/mount", {"file": opts[1], "cdrom": True, "readOnly": True})
        print(f"{was} was mounted; mounted {opts[1]} as CD-ROM. A running target lost the old drive: "
              "reboot it (or reattach) before reading the CD again", file=sys.stderr)
        raise SystemExit(3)
    if len(opts) == 1 and opts[0].startswith("/data/"):  # mount an image already on the device
        await ui_post(client, origin, "/storage/image/mount", {"file": opts[0], "cdrom": True, "readOnly": True})
        print(f"mounted {opts[0]} as CD-ROM")
        return
    if opts[:1] == ["upload"]:
        if len(opts) != 3:
            raise SystemExit("usage: iso upload FILE|URL SHA256")
        name = iso_name(opts[1])
        files = (await ui_post(client, origin, "/storage/image", method="GET")).get("files") or []
        have = [f for f in files if iso_matches(f, name)]
        if have:
            print(f"{have[0]} is already on the device")
        else:
            await iso_upload(client, origin, opts[1], opts[2])
            files = (await ui_post(client, origin, "/storage/image", method="GET")).get("files") or []
            have = [f for f in files if iso_matches(f, name)]
            if not have:
                raise SystemExit("upload finished but the image is not on the device (checksum?)")
        await ui_post(client, origin, "/storage/image/mount", {"file": have[0], "cdrom": True, "readOnly": True})
        print(f"mounted {have[0]} as CD-ROM")
        return
    if opts[:1] == ["eject"]:
        await ui_post(client, origin, "/storage/image/mount", {"file": ""})
        print("ejected")
        return
    if len(opts) != 2:
        raise SystemExit("usage: iso URL SHA256 | iso upload FILE|URL SHA256 | iso /data/X.iso | iso ensure /data/X.iso | iso list|status|eject")
    url, sha = opts
    name = iso_name(url)
    files = (await ui_post(client, origin, "/storage/image", method="GET")).get("files") or []
    have = [f for f in files if iso_matches(f, name)]
    if not have:
        try:
            await ui_post(client, origin, "/storage/download/image", {"file": url, "sha256": sha})
        except SystemExit as e:  # a re-run joins the device's running download
            if "download in progress" not in str(e):
                raise
            print("a download is already running on the device; waiting for it", flush=True)
        last = None
        progress = [0, time.time()]
        stall = float(os.environ.get("NANOKVM_STALL_SECONDS", "300"))
        while True:
            await asyncio.sleep(5)
            st = await ui_post(client, origin, "/storage/download/image/status", method="GET")
            state = st.get("status")
            if state == "idle":
                break
            if state not in ("in_progress", "paused"):
                raise SystemExit(f"device download ended with status {state!r}")
            got = st.get("downloadedBytes") or 0
            if got != progress[0]:
                progress[:] = [got, time.time()]
            elif time.time() - progress[1] > stall:
                raise SystemExit(f"no download progress for {stall:.0f}s; the device keeps trying "
                                 "on its own: re-run `iso URL SHA256` later to wait for it")
            line = f"{st.get('status')} {st.get('percentage') or ''} {st.get('bytesPerSecond', 0) // 1_000_000} MB/s"
            if line != last:
                print(line, flush=True)
                last = line
        files = (await ui_post(client, origin, "/storage/image", method="GET")).get("files") or []
        have = [f for f in files if iso_matches(f, name)]
        if not have:
            raise SystemExit("download ended but the image is not on the device (checksum or space?)")
    await ui_post(client, origin, "/storage/image/mount", {"file": have[0], "cdrom": True, "readOnly": True})
    print(f"mounted {have[0]} as CD-ROM")


def store_mcp_key(host, key):
    """Write the key to the Keychain through `security -i` on stdin, so it never appears in argv."""
    if not key or any(c in key for c in '"\\\n'):
        raise SystemExit("unexpected MCP API key format; not stored")
    line = f'add-generic-password -U -a nanokvm -s nanokvm-mcp-{host} -w "{key}"\n'
    r = subprocess.run(["security", "-i"], input=line, text=True, capture_output=True)
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip().replace(key, "<key>")
        raise SystemExit(f"Keychain write failed (security exit {r.returncode}: {err}).\n"
                         "Over SSH the login Keychain is locked: run `security unlock-keychain` "
                         "and retry, or use `mcp-key --key-file PATH`.")
    print(f"MCP API key stored in the login Keychain as nanokvm-mcp-{host}")


def store_mcp_key_file(path, key):
    """Write the key to a new 0600 file (for sessions without an unlocked Keychain)."""
    path = os.path.expanduser(path)
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    os.chmod(path, 0o600)
    print(f"MCP API key written to {path} (mode 0600); point NANOKVM_MCP_KEY_FILE at it")


_seq = 0


async def send_frame(client, source, kind, payload):
    """InputRouter frame: [3, 1, source, kind, 0, seq u32 LE, ms u32 LE, payload]."""
    global _seq
    _seq += 1
    frame = bytes([3, 1, source, kind, 0]) + struct.pack(
        "<II", _seq, int(time.time() * 1000) & 0xFFFFFFFF) + payload
    await client._session.send_ws(lambda ws: ws.send_bytes(frame))


async def kbd(client, mod, keys):
    await send_frame(client, 1, 1, bytes([mod, 0, *keys]).ljust(8, b"\0"))


async def tap(client, key, mod=0, hold=0.03):
    await kbd(client, mod, [key] if key else [])
    await asyncio.sleep(hold)
    await kbd(client, 0, [])
    await asyncio.sleep(0.03)


async def pointer(client, x, y, buttons=0, wheel=0):
    clamp = lambda v: int(max(0.0, min(1.0, v)) * 65535)
    await send_frame(client, 2, 3, struct.pack("<BHHh", buttons, clamp(x), clamp(y), wheel))


async def type_text(client, text):
    for ch in text:
        mod = 0
        if ch == "\n":
            await tap(client, NAMED["enter"])
            continue
        if ch == " ":
            await tap(client, NAMED["space"])
            continue
        if ch.isupper():
            mod, ch = MODS["shift"], ch.lower()
        elif ch in SHIFT_SYM:
            mod, ch = MODS["shift"], SHIFT_SYM[ch]
        key = PLAIN_SYM.get(ch) or (keycode(ch) if ch.isalnum() else None)
        if key is None:
            raise SystemExit(f"cannot type {ch!r} (US layout ASCII only)")
        await tap(client, key, mod)


async def screenshot(client, host, out):
    import aiohttp  # installed with nanokvm
    frames = bytearray()
    count = 0
    async with aiohttp.ClientSession(cookies={"nano-kvm-token": client.token}) as http:
        async with http.ws_connect(f"wss://{host}/api/stream/h264/direct",
                                   ssl=client._session._ssl_config) as ws:
            deadline = time.time() + 8
            while time.time() < deadline and count < 40:
                msg = await asyncio.wait_for(ws.receive(), 4)
                if msg.type == aiohttp.WSMsgType.BINARY:
                    start = msg.data.find(b"\x00\x00\x00\x01")  # strip the per-message header
                    if start >= 0:
                        frames += msg.data[start:]
                        count += 1
    if not count:
        raise SystemExit("no video frames (is the target powered on and its video connected?)")
    with tempfile.NamedTemporaryFile(suffix=".h264", delete=False) as tmp:
        tmp.write(frames)
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "h264", "-i", tmp.name, "-vf",
                        f"select=gte(n\\,{min(count - 1, 20)}),scale={W}:{H}",
                        "-frames:v", "1", "-q:v", "4", out], check=True)
    finally:
        os.unlink(tmp.name)
    print(out)


def type_chunks(text, size=None):
    """Split text for type_text: at most size characters, preferring to end a piece after a space."""
    size = size or int(os.environ.get("NANOKVM_TYPE_CHUNK", "32"))
    pieces = []
    while len(text) > size:
        cut = text.rfind(" ", 0, size) + 1 or size
        pieces.append(text[:cut])
        text = text[cut:]
    return pieces + [text] if text or not pieces else pieces


def mcp_call(argv):
    """mcp TOOL [JSON_ARGS] [OUT]: one call of a device MCP tool through nanokvm_mcp_bridge.

    Uses only the MCP key (no device login). Images are written to OUT (default TOOL-<time>.jpg);
    text is printed. Times out after NANOKVM_MCP_TIMEOUT (default 60 s) instead of hanging.

    type_text is sent in pieces of NANOKVM_TYPE_CHUNK characters (default 32), one call each, so a
    long command never runs into the timeout half typed; a failure says how much was typed.
    """
    import base64
    import json
    if not argv:
        raise SystemExit("usage: mcp TOOL [JSON_ARGS] [OUT]   (mcp tools  lists them)")
    timeout = float(os.environ.get("NANOKVM_MCP_TIMEOUT", "60"))
    bridge = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nanokvm_mcp_bridge.py")
    proc = subprocess.Popen([sys.executable, bridge], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)
    import selectors
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)

    def send(m):
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()

    def recv(rid):
        deadline = time.time() + timeout + 5
        while True:
            if not sel.select(max(0.0, deadline - time.time())):
                proc.kill()
                raise SystemExit(f"no answer within {timeout:.0f}s")
            line = proc.stdout.readline()
            if not line:
                raise SystemExit("bridge exited (see its message above)")
            m = json.loads(line)
            if m.get("id") == rid:
                return m

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "nanokvm_cli", "version": "1"}}})
        init = recv(1)
        if "error" in init:
            raise SystemExit(f"initialize: {init['error'].get('message')}")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        if argv[0] == "tools":
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            for t in recv(2).get("result", {}).get("tools", []):
                schema = t.get("inputSchema", {})
                shown = json.dumps(schema) if "--full" in argv else json.dumps(schema.get("properties", {}))[:160]
                print(f"{t['name']:22} {shown}")
            return
        args = json.loads(argv[1]) if len(argv) > 1 else {}
        calls = [args]
        if argv[0] == "type_text" and isinstance(args.get("text"), str):
            calls = [dict(args, text=piece) for piece in type_chunks(args["text"])]
        typed = 0
        for rid, call in enumerate(calls, 2):
            send({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                  "params": {"name": argv[0], "arguments": call}})
            try:
                r = recv(rid)
            except SystemExit as e:
                if typed:
                    raise SystemExit(f"{e} after {typed} of {len(args['text'])} characters were typed")
                raise
            result = r.get("result", {})
            if "error" in r or result.get("isError"):
                break
            typed += len(call.get("text", "")) if len(calls) > 1 else 0
        if "error" in r:
            where = f" after {typed} of {len(args['text'])} characters were typed" if typed else ""
            raise SystemExit(f"{argv[0]}: {r['error'].get('message')}{where}")
        if len(calls) > 1 and not result.get("isError"):
            print(json.dumps({"typed": typed, "calls": len(calls)}))
            return
        for c in result.get("content", []):
            if c.get("type") == "image":
                out = argv[2] if len(argv) > 2 else f"{argv[0]}-{int(time.time())}.jpg"
                with open(out, "wb") as f:
                    f.write(base64.b64decode(c["data"]))
                print(out)
            elif c.get("type") == "text":
                print(c.get("text"))
        if result.get("isError"):
            raise SystemExit(1)
    finally:
        if proc.poll() is None:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


async def run(argv):
    cmd = argv[0] if argv else ""
    host = need("NANOKVM_HOST")
    if cmd == "mcp":
        mcp_call(argv[1:])
        return
    if cmd == "fingerprint":
        print(fetch_fingerprint(host))
        return
    if cmd not in {"info", "mcp-key", "iso", "shot", "type", "key", "seq", "click", "move", "scroll"}:
        print(__doc__)
        return
    fp = os.environ.get("NANOKVM_FINGERPRINT")
    if not fp:
        raise SystemExit("NANOKVM_FINGERPRINT is not set; run `fingerprint` and verify it first")
    from nanokvm.client import NanoKVMClient
    async with NanoKVMClient(f"https://{host}/api/", ssl_fingerprint=fp.replace(":", "")) as client:
        await client.authenticate(os.environ.get("NANOKVM_USER", "admin"), get_password())
        if cmd == "info":
            print(await client.get_info())
        elif cmd == "iso":
            await iso(client, host, argv[1:])
        elif cmd == "mcp-key":
            opts = argv[1:]
            key_file = opts[opts.index("--key-file") + 1] if "--key-file" in opts else None
            key = await fetch_mcp_key(client, host, "--regenerate" in opts)
            if key_file:
                store_mcp_key_file(key_file, key)
            else:
                store_mcp_key(host, key)
        elif cmd == "shot":
            await screenshot(client, host, argv[1] if len(argv) > 1 else f"{int(time.time())}.jpg")
        elif cmd == "type":
            await type_text(client, argv[1])
        elif cmd == "key":
            mod, key = parse_combo(argv[1])
            await tap(client, key, mod)
        elif cmd == "seq":
            for token in argv[1:]:
                name, _, times = token.partition("*")
                mod, key = parse_combo(name)
                for _ in range(int(times or 1)):
                    await tap(client, key, mod, hold=0.09)
                    await asyncio.sleep(0.12)
        elif cmd == "click":
            x, y = float(argv[1]) / W, float(argv[2]) / H
            button = 2 if "right" in argv[3:] else 1
            await pointer(client, x, y, 0)
            await asyncio.sleep(0.15)
            for _ in range(2 if "dbl" in argv[3:] else 1):
                await pointer(client, x, y, button)
                await asyncio.sleep(0.07)
                await pointer(client, x, y, 0)
                await asyncio.sleep(0.1)
        elif cmd == "move":
            await pointer(client, float(argv[1]) / W, float(argv[2]) / H)
        elif cmd == "scroll":
            await pointer(client, 0.5, 0.5, 0, int(float(argv[1])))
        await asyncio.sleep(0.3)  # let queued WebSocket frames flush


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1:]))
