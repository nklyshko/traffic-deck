# Release notes

## Unreleased

### PCAP imports now use the native decode engine by default

The import flag `--decoder` has been replaced by `--engine` with no alias. Update scripts
that pass the old flag. If you run `gateway import` without `--engine`, TrafficDeck now uses the same in-process
Go pipeline as live capture instead of tshark. You no longer need tshark for default imports.
The two engines can produce different results for the same capture.

To keep the previous behavior, install tshark and pass `--engine tshark` explicitly.
This fallback is deprecated. `--engine native` selects the native engine.
See [capture sources](capture-sources.md) for the fallback's limitations.
