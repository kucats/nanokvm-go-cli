# nanokvm-go-cli

Drive a [Sipeed NanoKVM](https://github.com/sipeed/NanoKVM) from a script: take screenshots and send
keyboard/mouse input to the target machine, with no browser. Intended for unattended OS (re)installs
and other KVM automation.

Despite the repository name this is a single-file Python tool (`nanokvm_cli.py`). It is
vendor/OS neutral: nothing in it is specific to the machine behind the KVM.

## Requirements

- Python 3.11+
- `ffmpeg` on `PATH` (decodes the H.264 screenshot)
- The async client [python-nanokvm](https://github.com/puddly/python-nanokvm) (Apache-2.0):

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install git+https://github.com/puddly/python-nanokvm
```

## Usage

The NanoKVM web server uses a self-signed certificate, so the tool pins its SHA-256 fingerprint
instead of disabling TLS verification.

```sh
export NANOKVM_HOST=192.0.2.10
python nanokvm_cli.py fingerprint            # TLS handshake only, no credentials are sent
# Compare the value with the one shown in the device's web UI / on its console, then:
export NANOKVM_FINGERPRINT=<that value>
export NANOKVM_USER=admin                    # default
export NANOKVM_PASSWORD_FILE=~/.nanokvm-pw   # or NANOKVM_PASSWORD, or you are prompted

python nanokvm_cli.py shot screen.jpg
python nanokvm_cli.py key win+r
python nanokvm_cli.py type "notepad"
python nanokvm_cli.py key enter
python nanokvm_cli.py seq down*5 tab enter
python nanokvm_cli.py click 960 540          # pixels in the 1920x1080 screenshot frame
```

Passwords are never accepted as command-line arguments. Change the device's factory login before
using this on a network you do not fully control.

### Virtual media (NanoKVM-Go)

```sh
python nanokvm_cli.py iso https://.../image.iso <sha256>   # the device downloads it, checks the hash, mounts it as CD-ROM
python nanokvm_cli.py iso upload FILE|URL <sha256>         # push it from here (or relay a LAN URL) in 8 MiB chunks, then mount
python nanokvm_cli.py iso status                           # mounted image and download progress
python nanokvm_cli.py iso list                             # images stored on the device (/data)
python nanokvm_cli.py iso /data/image.iso                  # mount one that is already there
python nanokvm_cli.py iso ensure /data/image.iso           # mount it only if it is not mounted; exit 3 after a remount
python nanokvm_cli.py iso eject
```

These need the device login; the MCP key does not open the storage API (`unauthorized`). Re-running
`iso URL` while the device is still downloading waits for that download; it stops on a failed download
or after `NANOKVM_STALL_SECONDS` (default 300) without progress. Downloads went at about
1 MB/s on a NanoKVM Go, so a 1 GB ISO takes ~15 minutes; run it with `nohup ... > log &`.

The device refuses to download from private (LAN) addresses (`invalid url`) unless
`security.download.allowedCIDRs`/`allowedHosts` in `/etc/kvm/server.yaml` allow them, and it verifies
TLS certificates. `iso upload` avoids both: it reads a local file or any http(s) URL on this machine and
sends it through the web UI's chunked upload endpoint (exactly 8 MiB per chunk, one at a time; a busy
chunk is retried). An 11.7 GB RHEL DVD relayed from a LAN server took about 25 minutes.

The device can drop the virtual CD on its own during a long session: `iso status` then shows nothing
mounted and a live system booted from the CD starts failing with SquashFS I/O errors. `iso ensure`
puts it back, but a running target has lost the old drive, so reboot it. Booting a Fedora/RHEL live or
rescue image with `rd.live.ram=1` copies the image into RAM first and makes the drop harmless.

## MCP bridge (`nanokvm_mcp_bridge.py`)

Newer NanoKVM-Go firmware has its own MCP service (Streamable HTTP at `https://HOST/api/mcp`,
`Authorization: Bearer <key>`, enabled and keyed in **Settings > AI**). Its certificate is self-signed
for `CN=localhost`, so MCP clients cannot verify it by name. The bridge is a stdio MCP server that
relays every JSON-RPC message to the device over HTTPS with the certificate fingerprint pinned.

The key is read from a file (`NANOKVM_MCP_KEY_FILE`), a command (`NANOKVM_MCP_KEY_CMD`), or by default
the macOS login Keychain; never from argv or the environment:

```sh
python nanokvm_cli.py mcp-key                 # log in, read the key, store it in the Keychain (not printed)
python nanokvm_cli.py mcp-key --regenerate    # issue a new key, then read and store it
python nanokvm_cli.py mcp-key --key-file ~/.config/nanokvm/$NANOKVM_HOST.mcp-key   # 0600 file instead
# or by hand: security add-generic-password -a nanokvm -s nanokvm-mcp-$NANOKVM_HOST -w
claude mcp add nanokvm -s user -e NANOKVM_HOST=$NANOKVM_HOST -e NANOKVM_FINGERPRINT=$NANOKVM_FINGERPRINT \
    -- "$PWD/.venv/bin/python" "$PWD/nanokvm_mcp_bridge.py"
```

The bridge needs only `aiohttp`, which comes with python-nanokvm. It reads the key each time it
starts, so after a rotation restart or reconnect the MCP client.

Notes on `mcp-key`:

- It needs the device login (`NANOKVM_PASSWORD_FILE`, `NANOKVM_PASSWORD`, or the prompt); the bridge
  itself only ever uses the MCP key.
- `--regenerate` invalidates the previous key at once, so every client using it stops working until it
  gets the new one. The regenerate answer carries only `mcpApiKeyMasked`, so the tool reads the new
  key with a second request.
- With two-factor login on, the device asks for a one-time challenge first (`code -3`); `mcp-key` stops
  there. Copy the key from **Settings > AI** and store it by hand.
- In a remote shell (SSH) the login Keychain is locked and `security` exits with status 36. Run
  `security unlock-keychain` first, or use `--key-file` and point `NANOKVM_MCP_KEY_FILE` at that file.

One-shot tool calls from a shell, with the MCP key only (no device login):

```sh
python nanokvm_cli.py mcp tools [--full]                          # list the device tools (--full: whole schemas)
python nanokvm_cli.py mcp screenshot '{"quality":60}' screen.jpg
python nanokvm_cli.py mcp press_keys '{"keys":["ShiftLeft","F10"]}'
python nanokvm_cli.py mcp type_text '{"text":"ip -4 -br a\n"}'
python nanokvm_cli.py mcp click_mouse '{"button":"left","mode":"absolute","x":0.5,"y":0.5}'
```

Every device answer is bounded by `NANOKVM_MCP_TIMEOUT` (default 60 s). A screenshot taken while the
target switches video mode (POST to boot loader to kernel) can otherwise wait for good; pass
`"timeoutMs"` to `screenshot` as well. `type_text` goes to whatever has focus: in Windows setup a
`Shift+F10` prompt opens behind the setup window until it is clicked.

The device answers `type_text` only after it has typed everything, and a long command could run into
the timeout half typed. The CLI therefore sends `type_text` in pieces of `NANOKVM_TYPE_CHUNK`
characters (default 32, split after a space where possible), one call each, and prints
`{"typed": N, "calls": K}`; if a piece fails it says how many characters were already typed. A
130-character line took about 11 s in 5 calls.

Errors (wrong key 401, service disabled 403, fingerprint mismatch, timeout) come back as JSON-RPC
errors and on stderr. The MCP key authorises every enabled device tool: treat it like the login password.

## Firmware notes

`nanokvm_cli.py` was tested against NanoKVM image v1.0.9 / application 0.2.2; the MCP bridge and
`mcp-key` against NanoKVM-Go (MCP server `nanokvm-remote-control` v1.0.0).

NanoKVM-Go specifics:

- MCP key: `POST /api/ai/mcp/key` (and `/api/ai/mcp/key/regenerate`) with the session cookie and a
  same-origin `Origin` header, no body; answer `{"code": 0, "data": {"mcpApiKey": ...}}`. A
  cookie-authenticated POST without `Origin` is refused with 403 (CSRF check). python-nanokvm's
  `get_mcp_config()` targets Sipeed's `/api/mcp/config` (404 here) and refuses these boards because
  their hardware detects as "Unknown".

On the image v1.0.9 / application 0.2.2 lineage:

- Screenshots: `wss://HOST/api/stream/h264/direct` (cookie `nano-kvm-token`). Every binary message
  has a small header in front of an Annex-B H.264 NAL unit; cut each message at the first
  `00 00 00 01` and feed the concatenation to `ffmpeg -f h264`. `/api/stream/mjpeg` returns 404.
- Input: `wss://HOST/api/ws`, binary frames
  `[3, 1, source, kind, 0, seq u32le, ms u32le, payload]`.
  Keyboard is `source=1, kind=1` with an 8-byte HID boot report; absolute pointer is
  `source=2, kind=3` with `buttons u8, x u16, y u16, wheel i16` (0..65535 per axis).
- `POST /api/hid/paste` answers 403 here, so text is typed key by key. Keep the key hold time short:
  a long hold on a busy target turns into auto-repeat and doubled letters.
- `video-status: -1` on the stream means no HDMI signal (target asleep or its output switched off).

## License

GPL-3.0-or-later, see `LICENSE`. python-nanokvm is a separate Apache-2.0 dependency.
