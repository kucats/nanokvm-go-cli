#!/usr/bin/env python3
"""nanokvm_mcp_bridge: stdio MCP server that relays to a NanoKVM's built-in MCP service.

NanoKVM-Go firmware serves MCP (Streamable HTTP) at https://HOST/api/mcp behind a Bearer API key
(Settings > AI > MCP Service). Its web certificate is self-signed for CN=localhost, so an MCP client
cannot verify it by name. This bridge speaks stdio to the client and HTTPS to the device, pinning
the certificate's SHA-256 fingerprint instead of turning verification off.

Configuration (environment variables):
  NANOKVM_HOST          host or IP of the NanoKVM (required)
  NANOKVM_FINGERPRINT   SHA-256 of the device certificate (hex, colons optional); get it with
                        `nanokvm_cli.py fingerprint` and compare it out of band
  NANOKVM_MCP_KEY_FILE  file holding the MCP API key, or
  NANOKVM_MCP_TIMEOUT   seconds to wait for one device answer (default 60); a tool call that hangs
                        (e.g. a screenshot while the target switches video mode) returns an error
  NANOKVM_MCP_KEY_CMD   command printing it; default on macOS reads the login Keychain item
                        service "nanokvm-mcp-<HOST>" (add it with
                        `security add-generic-password -a nanokvm -s nanokvm-mcp-<HOST> -w`)

The key is never taken from the command line or an environment variable, and never logged.
Diagnostics go to stderr; stdout carries only JSON-RPC.

Register with Claude Code:
  claude mcp add nanokvm -s user -e NANOKVM_HOST=... -e NANOKVM_FINGERPRINT=... \
      -- /path/to/.venv/bin/python /path/to/nanokvm_mcp_bridge.py
"""
import asyncio
import json
import os
import shlex
import subprocess
import sys

import aiohttp

PROTOCOL_HEADER = "MCP-Protocol-Version"
SESSION_HEADER = "Mcp-Session-Id"


def log(msg):
    print(f"nanokvm-mcp-bridge: {msg}", file=sys.stderr, flush=True)


def need(var):
    value = os.environ.get(var)
    if not value:
        raise SystemExit(f"{var} is not set")
    return value


def read_key(host):
    path = os.environ.get("NANOKVM_MCP_KEY_FILE")
    if path:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            key = f.read().strip()
    else:
        cmd = os.environ.get("NANOKVM_MCP_KEY_CMD") or shlex.join(
            ["security", "find-generic-password", "-a", "nanokvm", "-s", f"nanokvm-mcp-{host}", "-w"])
        result = subprocess.run(shlex.split(cmd), capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(f"could not read the MCP API key ({cmd!r} exited {result.returncode})")
        key = result.stdout.strip()
    if not key:
        raise SystemExit("the MCP API key is empty")
    return key


class Bridge:
    def __init__(self, host, fingerprint, key):
        self.url = f"https://{host}/api/mcp"
        self.ssl = aiohttp.Fingerprint(bytes.fromhex(fingerprint.replace(":", "")))
        self.auth = f"Bearer {key}"
        self.session_id = None
        self.protocol = None
        self.out_lock = asyncio.Lock()
        self.http = None
        self.pending = set()
        self.timeout = float(os.environ.get("NANOKVM_MCP_TIMEOUT", "60"))

    def headers(self, extra=None):
        h = {"Authorization": self.auth, "Accept": "application/json, text/event-stream"}
        if self.session_id:
            h[SESSION_HEADER] = self.session_id
        if self.protocol:
            h[PROTOCOL_HEADER] = self.protocol
        if extra:
            h.update(extra)
        return h

    async def emit(self, message):
        line = json.dumps(message, separators=(",", ":")) + "\n"
        async with self.out_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    async def emit_error(self, request, code, text):
        if isinstance(request, dict) and "id" in request and "method" in request:
            await self.emit({"jsonrpc": "2.0", "id": request["id"],
                             "error": {"code": code, "message": text}})

    def note_protocol(self, message):
        result = message.get("result") if isinstance(message, dict) else None
        if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
            self.protocol = result["protocolVersion"]

    async def relay(self, message):
        try:
            async with self.http.post(self.url, json=message, ssl=self.ssl,
                                      headers=self.headers({"Content-Type": "application/json"}),
                                      timeout=aiohttp.ClientTimeout(total=self.timeout, sock_connect=10)) as rsp:
                sid = rsp.headers.get(SESSION_HEADER)
                if sid:
                    self.session_id = sid
                if rsp.status == 202:
                    return
                if rsp.status >= 400:
                    body = (await rsp.text())[:300]
                    log(f"HTTP {rsp.status}: {body}")
                    if rsp.status == 404 and self.session_id:
                        self.session_id = None  # session expired; the client has to re-initialise
                    await self.emit_error(message, -32000, f"NanoKVM HTTP {rsp.status}: {body}")
                    return
                ctype = rsp.headers.get("Content-Type", "")
                if ctype.startswith("text/event-stream"):
                    await self.read_sse(rsp)
                else:
                    text = await rsp.text()
                    if text.strip():
                        payload = json.loads(text)
                        for m in payload if isinstance(payload, list) else [payload]:
                            self.note_protocol(m)
                            await self.emit(m)
        except aiohttp.ServerFingerprintMismatch:
            log("certificate fingerprint mismatch; refusing to talk to this device")
            await self.emit_error(message, -32000, "NanoKVM certificate fingerprint mismatch")
        except asyncio.TimeoutError:
            what = message.get("method") if isinstance(message, dict) else "request"
            log(f"{what}: no answer within {self.timeout:g}s")
            await self.emit_error(message, -32001, f"NanoKVM did not answer {what} within "
                                  f"{self.timeout:.0f}s (target switching video mode or asleep?)")
        except (aiohttp.ClientError, json.JSONDecodeError) as e:
            log(f"relay failed: {type(e).__name__}: {e}")
            await self.emit_error(message, -32000, f"NanoKVM unreachable: {type(e).__name__}")

    async def read_sse(self, rsp):
        data = []
        async for raw in rsp.content:
            line = raw.decode("utf-8").rstrip("\r\n")
            if line.startswith("data:"):
                data.append(line[5:].lstrip(" "))
            elif line == "" and data:
                payload = json.loads("\n".join(data))
                data = []
                for m in payload if isinstance(payload, list) else [payload]:
                    self.note_protocol(m)
                    await self.emit(m)

    async def run(self):
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=64 * 1024 * 1024)
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        async with aiohttp.ClientSession() as self.http:
            while line := await reader.readline():
                if not line.strip():
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    log("ignored a non-JSON line on stdin")
                    continue
                if isinstance(message, dict) and message.get("method") == "initialize":
                    self.session_id = None  # a fresh initialize starts a new device session
                    await self.relay(message)  # wait: later messages need its session id
                    continue
                task = asyncio.create_task(self.relay(message))
                self.pending.add(task)
                task.add_done_callback(self.pending.discard)
            if self.pending:
                await asyncio.wait(self.pending, timeout=10)
            if self.session_id:
                try:
                    async with self.http.delete(self.url, ssl=self.ssl, headers=self.headers(),
                                                timeout=aiohttp.ClientTimeout(total=5)):
                        pass
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    pass


def main():
    host = need("NANOKVM_HOST")
    fingerprint = need("NANOKVM_FINGERPRINT")
    asyncio.run(Bridge(host, fingerprint, read_key(host)).run())


if __name__ == "__main__":
    main()
