# Shared IPC snapshot

The stand-alone UI branch cannot resolve a Cargo path to a sibling directory that has yet to land. These two crates are unmodified sources from ThroneNext commit `d317573`, directories `rust-core/crates/throne-ipc` and `rust-core/crates/throne-model`, under the [project license](../../LICENSE). Only their workspace metadata lives in this directory. There is no engine or storage implementation here.

After integration point `throne-ipc` in [Cargo.toml](../Cargo.toml) at `../rust-core/crates/throne-ipc`, refresh the UI lockfile, run the protocol and live tests, then retire this snapshot. Make future protocol changes in the shared crates.
