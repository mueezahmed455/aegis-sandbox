# aegis-sandbox

[![CI](https://github.com/mueezahmed455/aegis-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/aegis-sandbox/actions/workflows/ci.yml)

Deterministic, deny-by-default WebAssembly capability sandbox and host-isolation core in pure Rust `std` (zero external crates, Rust 2024 edition).

## What it implements

- **`CapabilityManifest`**: deny-by-default capability configuration (`max_memory_bytes`, `fuel_limit`, `allow_network`, `allowed_preopens`).
- **`SandboxHost`**:
  - Component-wise virtual preopen matching (longest prefix wins, so nested `read_only` grants override broader parents and `/sandbox2` never matches `/sandbox`).
  - Lexical normalization and ancestor canonicalization for path-traversal (`..`), absolute-escape, NUL-byte, symlink-escape, symlink+`..`, and dangling-symlink defense while still resolving non-existent targets inside an allowed root.
  - Read-only preopen enforcement (`AccessMode::Write` denied).
  - Network capability gate (denied unless `allow_network` is `true`).
  - Hard linear-memory allocation guard (`alloc`) with overflow checking (`Trap::OutOfMemory`) and linear-memory bounds traps (`Trap::MemoryOutOfBounds`).
  - Deterministic fuel watchdog (`consume_fuel`) that traps with `Trap::OutOfFuel` and locks the sandbox into a trapped state.
  - Structured **`TranscriptEvent`** JSONL serializer with RFC 8259 string escaping recording `seq`, `call`, `target`, `decision` (`allow`/`deny`/`trap`), `fuel_remaining`, `exit_status`, and `detail`.
- **`wasm_vm` (pure-`std` WebAssembly 1.0 binary VM)**:
  - Parses real `.wasm` binaries (`\0asm` magic, version `1`, unsigned/signed LEB128 varints, and core sections: Type, Import, Function, Memory, Export, Code, Data) and cleanly rejects malformed, truncated, or bad-magic modules.
  - Executes MVP `i32` stack-machine bytecode (`i32.const`, `local.get`/`local.set`, `i32.add`/`sub`/`mul`, `i32.lt_s`/`eq`/`eqz`, `block`/`loop`/`br`/`br_if`/`end`/`return`/`drop`, `i32.load`/`i32.store`, `call`).
  - Per-instruction fuel metering directly via `SandboxHost::consume_fuel(1)` so infinite loops trap deterministically with `Trap::OutOfFuel`.
  - Hard 64 KiB Wasm page ceiling enforced against `manifest.max_memory_bytes` before allocation, plus strict bounds-checked `i32.load`/`i32.store` (`Trap::MemoryOutOfBounds`).
  - Capability-gated host imports (`env.fs_read(path_ptr, path_len) -> i32`, `env.net_connect(url_ptr, url_len) -> i32`) reading UTF-8 arguments from Wasm linear memory and routing through `SandboxHost` policy checks and the JSONL replay transcript (`-1` on denial).

## Usage

```sh
cargo clippy --all-targets -- -D warnings
cargo test
cargo run
```

`cargo run` creates a temporary preopen directory, builds and executes five valid `.wasm` binaries (arithmetic + linear memory, allowed `env.fs_read`, blocked `../../etc/passwd` traversal, denied `env.net_connect`, and an infinite loop trapped by fuel exhaustion), prints a summary to stderr and the JSONL replay transcript to stdout, and cleans up the temp directory.

## Scope note

This crate implements a **pure-Rust `std` MVP `i32` WebAssembly 1.0 binary parser and interpreter** integrated with a deny-by-default host capability layer. It is intentionally scoped to the `i32` core subset and two host imports (`env.fs_read`, `env.net_connect`) — it is **not** a full Wasmtime/WASI Preview 2 runtime (no `i64`/`f32`/`f64`, tables/indirect calls, globals, `memory.grow`, SIMD, or full WASI syscalls).
