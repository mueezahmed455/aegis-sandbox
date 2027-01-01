# aegis-sandbox

Deterministic, deny-by-default capability policy and host-isolation core in pure Rust `std` (zero external crates, Rust 2024 edition).

## What it implements

- **`CapabilityManifest`**: deny-by-default capability configuration (`max_memory_bytes`, `fuel_limit`, `allow_network`, `allowed_preopens`).
- **`SandboxHost`**:
  - Component-wise virtual preopen matching (longest prefix wins, so nested `read_only` grants override broader parents and `/sandbox2` never matches `/sandbox`).
  - Lexical normalization and ancestor canonicalization for path-traversal (`..`), absolute-escape, NUL-byte, symlink-escape, symlink+`..`, and dangling-symlink defense while still resolving non-existent targets inside an allowed root.
  - Read-only preopen enforcement (`AccessMode::Write` denied).
  - Network capability gate (denied unless `allow_network` is `true`).
  - Hard linear-memory allocation guard (`alloc`) with overflow checking that traps with `Trap::OutOfMemory`.
  - Deterministic fuel watchdog (`consume_fuel`) that traps with `Trap::OutOfFuel` and locks the sandbox into a trapped state.
  - Structured **`TranscriptEvent`** JSONL serializer with RFC 8259 string escaping recording `seq`, `call`, `target`, `decision` (`allow`/`deny`/`trap`), `fuel_remaining`, `exit_status`, and `detail`.

## Usage

```sh
cargo test
cargo run
```

`cargo run` creates a temporary preopen directory, simulates an untrusted plugin attempting a valid read, a `../../etc/passwd` traversal escape, an unauthorized network call, and fuel exhaustion, and prints the JSONL replay transcript to stdout before cleaning up the temp directory.

## Scope note

This crate implements the **host-side capability policy, isolation guards, and replay transcript** in pure `std` only. It does **not** execute WebAssembly bytecode; Wasmtime/WASI guest linking is the next step once external crates are enabled.
