// Package decoderworkspace owns ADR-0016's wheel exports and TrafficDeck-managed
// decoder environments. It does not activate a running gateway's host.
//
// Integration: construct New(config.Home(), install.Checkout(), install.Prefix(), install.Version()).
// Prefix wins over checkout; neither cwd nor PATH selects source code.
//
// When [decoders] in config.toml is empty, Select and Sync use the prebuilt host
// directly ($PREFIX/venvs/decoder_host or <checkout>/decoders/host/.venv) without
// invoking uv or writing to $TRAFFIC_DECK_HOME.
//
// When custom decoders are configured, Sync prepares an isolated environment under
// $TRAFFIC_DECK_HOME/decoder-env/ (installed) or <checkout>/.decoder-build/decoder-env/
// (dev), validates it with `uv pip check` and `--probe`, atomically updates
// active.toml (recording env_id, trafficdeck_version, desired_hash), and prunes
// older environments while keeping at most the immediately preceding one for any
// still-running host. Select never invokes uv, spawns Python, or unzips wheels.
package decoderworkspace
