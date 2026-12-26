# Install

Use [**mise**](https://mise.jdx.dev) (provisions Go, Python, Node.js, uv and buf). For live browser capture, install the
**Wireshark CLI** (`dumpcap` for live capture; `tshark` is optional and only needed for
deprecated `--engine tshark` fallback or `GATEWAY_TSHARK_VERIFY` — default live decode
and pcap import need neither).

```sh
git clone https://github.com/nklyshko/traffic-deck.git traffic-deck && cd traffic-deck
mise install
make build
```

For live capture you also need permission to capture packets: on Linux join the
`wireshark` group (`sudo usermod -aG wireshark $USER`, then re-login); on macOS install
Wireshark's ChmodBPF helper.

## A frozen install beside the checkout

`make install` freezes the current commit into `~/.local/share/trafficdeck` and links
`trafficdeck` into `~/.local/bin`. That copy runs its own code from any directory, until you run
`make install` again; `make build && ./trafficdeck` stays the dev build of its own worktree.

- It refuses uncommitted changes; `ALLOW_DIRTY=1` installs them and records that it did.
- `VIEWER=web` makes bare `trafficdeck` open the web viewer; reinstalls keep the choice.
- `PREFIX`, `BINDIR` and `COMPONENTS` narrow where and what. To uninstall, delete the prefix and
  the link.
- On macOS, after `make install-pktap`, `trafficdeck pktap` starts the per-process Chrome source
  (it asks for sudo).
- The install brings its own Python, and every Frida version Android captures can use.
- The installer provisions the built-in decoder host, not external packages. With the Gateway
  running, use `trafficdeck decoders list` and, if needed, `trafficdeck decoders prepare` to
  rebuild for a changed runtime without advancing Git revisions. Install only trusted code:
  even update previews can run build scripts. [Protocol decoders](decoders.md) covers
  installation, recovery and manual migration from `decoders.toml` and standalone files.
- Installed copies use `~/.traffic-deck` and dev builds use an untracked `<checkout>/.traffic-deck`
  (and `<checkout>/data`), so dev and installed state stay isolated. Only one Gateway can own a home.
  Running both at once also needs a different `GATEWAY_ADDR` and `MCP_PORT` on one of them. Going back to an older install
  after a newer one has migrated your data isn't supported. See [ADR-0017](adr/0017-frozen-install.md).

## Quick start

```sh
./trafficdeck
```

That runs the gateway in-process and the TUI in the foreground. The gateway supervises
capture, so there is no second terminal: press **`a`** on the sessions screen to start a
capture (pick a source, step through its options), **`s`** to stop it. `↑/↓`+`Enter` drills
in, `Esc` goes back, `q` quits — and quitting shuts the gateway down cleanly.

To run them apart (headless gateway, remote or multiple viewers):

```sh
make run       # gateway only
tui/run.sh     # the TUI, GATEWAY_ADDR overridable
```
