// Package decoderworkspace owns ADR-0016's wheel exports and immutable decoder
// environment generations. It does not activate a running gateway's host.
//
// Integration: construct New(config.Home(), install.Checkout(), install.Prefix()).
// Prefix wins over checkout; neither the process cwd nor PATH selects source code.
// Call Select at startup, and launch its Argv directly (never through a shell).
// Status is the same read-only operation. Both may inspect the prepared Python's
// ABI, but never invoke uv, build sources, create directories or download Python.
// A nonempty Argv with Status "sync-required" is an explicitly degraded built-in
// host; "pending" retains a previous generation. An unavailable selected generation
// returns an error and no replacement argv.
//
// Export(ctx, dir, "decoders"|"capture"|"all"|"") exports public wheels only.
// Add records a package (or absolute editable project) in home/config.toml before
// calling Sync. Failed Add/Sync leaves the desired declaration visible and the
// active pointer unchanged. Sync(ctx, false) preserves compatible lock resolutions;
// Sync(ctx, true) explicitly upgrades them. Unchanged, intact selections are a no-op
// on ordinary Sync. Editable pyproject.toml/uv.lock changes require a new generation;
// code-only edits need a host restart, not dependency installation. Only explicit
// Export/Sync builds dev wheels; the prepared dev host Python must already exist.
//
// Successful Sync returns the prepared launch and atomically selects it for future
// launches. The caller must separately send RuntimeID and Generation to the running
// gateway's control activation API, which must reject a runtime mismatch. Generations
// are never renamed or garbage-collected here, since a live host may still use one.
// Per-runtime flock serializes sync; a separate config flock avoids lost Add updates.
//
// --probe must print a JSON object with a diagnostics array. Any discovery diagnostic
// rejects activation. The disposable process inherits TRAFFIC_DECK_HOME so local
// decoder files participate in the same discovery as a launched host.
package decoderworkspace
