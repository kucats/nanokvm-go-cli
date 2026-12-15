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

## MCP bridge (`nanokvm_mcp_bridge.py`)

Newer NanoKVM-Go firmware has its own MCP service (Streamable HTTP at `https://HOST/api/mcp`,
`Authorization: Bearer <key>`, enabled and keyed in **Settings > AI**). Its certificate is self-signed
for `CN=localhost`, so MCP clients cannot verify it by name. The bridge is a stdio MCP server that
relays every JSON-RPC message to the device over HTTPS with the certificate fingerprint pinned.

The key is read from a file (`NANOKVM_MCP_KEY_FILE`), a command (`NANOKVM_MCP_KEY_CMD`), or by default
the macOS login Keychain; never from argv or the environment:

```sh
python nanokvm_cli.py mcp-key        # logs in, reads the key, stores it in the Keychain (not printed)
python nanokvm_cli.py mcp-key --regenerate   # issue a new key first; every old client stops working
# or by hand: security add-generic-password -a nanokvm -s nanokvm-mcp-$NANOKVM_HOST -w
pip install aiohttp                                                          # comes with python-nanokvm
claude mcp add nanokvm -s user -e NANOKVM_HOST=$NANOKVM_HOST -e NANOKVM_FINGERPRINT=$NANOKVM_FINGERPRINT \
    -- "$PWD/.venv/bin/python" "$PWD/nanokvm_mcp_bridge.py"
```

Errors (wrong key 401, service disabled 403, fingerprint mismatch) come back as JSON-RPC errors and on
stderr. The MCP key authorises every enabled device tool: treat it like the login password.

## Firmware notes

Tested against NanoKVM image v1.0.9 / application 0.2.2. On this firmware lineage:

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
