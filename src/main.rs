use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_sandbox::wasm_vm::wasm_builder::{
    build_arith_memory_wasm, build_host_call_wasm, build_infinite_loop_wasm,
};
use aegis_sandbox::wasm_vm::{WASM_PAGE_SIZE, run_export};
use aegis_sandbox::{CapabilityManifest, PreopenGrant, SandboxHost};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let sandbox_root =
        std::env::temp_dir().join(format!("aegis-demo-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&sandbox_root)?;
    fs::write(
        sandbox_root.join("greeting.txt"),
        b"hello from aegis-sandbox\n",
    )?;

    let manifest = CapabilityManifest {
        max_memory_bytes: 4 * WASM_PAGE_SIZE,
        fuel_limit: 32,
        allow_network: false,
        allowed_preopens: vec![PreopenGrant {
            virtual_prefix: PathBuf::from("/sandbox"),
            host_root: sandbox_root.clone(),
            read_only: true,
        }],
    };

    let mut host = SandboxHost::new(manifest);

    // 1. Real Wasm arithmetic + linear-memory store/load.
    let arith_wasm = build_arith_memory_wasm();
    let arith_res = run_export(&arith_wasm, "compute", &[6, 7], &mut host)?;
    eprintln!("[wasm] compute(6, 7) -> {arith_res:?}");

    // 2. Guest calling env.fs_read on an allowed read-only preopen file.
    let read_ok_wasm = build_host_call_wasm("fs_read", "/sandbox/greeting.txt");
    let read_ok_res = run_export(&read_ok_wasm, "run", &[], &mut host)?;
    eprintln!("[wasm] env.fs_read(/sandbox/greeting.txt) -> {read_ok_res:?} bytes");

    // 3. Guest calling env.fs_read with path traversal (blocked by host guard).
    let traversal_wasm = build_host_call_wasm("fs_read", "/sandbox/../../etc/passwd");
    let traversal_res = run_export(&traversal_wasm, "run", &[], &mut host)?;
    eprintln!("[wasm] env.fs_read(/sandbox/../../etc/passwd) -> {traversal_res:?}");

    // 4. Guest calling env.net_connect (denied by default).
    let net_wasm = build_host_call_wasm("net_connect", "https://example.invalid/exfil");
    let net_res = run_export(&net_wasm, "run", &[], &mut host)?;
    eprintln!("[wasm] env.net_connect(https://example.invalid/exfil) -> {net_res:?}");

    // 5. Guest infinite loop trapped deterministically by per-instruction fuel metering.
    let loop_wasm = build_infinite_loop_wasm();
    let loop_res = run_export(&loop_wasm, "spin", &[], &mut host);
    eprintln!("[wasm] infinite loop -> {loop_res:?}");

    println!("{}", host.transcript_jsonl());

    let _ = fs::remove_dir_all(&sandbox_root);
    Ok(())
}
