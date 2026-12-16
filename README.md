# syncro-protocol

Shared `no_std`, zero-dependency HID protocol for the Syncro SimHub plugin and
shifter daemon.

Includes telemetry, joystick reports, mode control, parameter metadata and
set/get packets, and preset storage and management. Vendor packets use
[`PROTO_VERSION`](src/lib.rs); preset files have a separate version and CRC-32.

This crate also provides the XFER file-transfer engine used to move firmware and
other files over HID, versioned by [`XFER_PROTO_VERSION`](src/lib.rs).

## Use

```toml
[dependencies]
syncro-protocol = { git = "https://git.dbl.sh/deadbandinc/syncro-protocol", rev = "<commit-sha>" }

[patch."https://git.dbl.sh/deadbandinc/syncro-protocol"]
syncro-protocol = { path = "../syncro-protocol" }
```

Update the consumer lockfile and Nix `outputHashes` after changing `rev`.

## Check

```sh
cargo fmt --all -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```
