use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_sandbox::{CapabilityManifest, PreopenGrant, SandboxHost};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let sandbox_root = std::env::temp_dir().join(format!("aegis-demo-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&sandbox_root)?;
    let greeting = sandbox_root.join("greeting.txt");
    fs::write(&greeting, b"hello from aegis-sandbox\n")?;

    let manifest = CapabilityManifest {
        max_memory_bytes: 4096,
        fuel_limit: 25,
        allow_network: false,
        allowed_preopens: vec![PreopenGrant {
            virtual_prefix: PathBuf::from("/sandbox"),
            host_root: sandbox_root.clone(),
            read_only: true,
        }],
    };

    let mut host = SandboxHost::new(manifest);

    // 1. Valid read inside the read-only preopen.
    let _ = host.consume_fuel(5);
    let _ = host.alloc(256);
    let _ = host.read_file("/sandbox/greeting.txt");

    // 2. Path-traversal escape attempt.
    let _ = host.consume_fuel(5);
    let _ = host.read_file("/sandbox/../../etc/passwd");

    // 3. Unauthorized network call (deny-by-default).
    let _ = host.consume_fuel(5);
    let _ = host.check_network("https://example.invalid/exfil");

    // 4. Deterministic fuel exhaustion.
    let _ = host.consume_fuel(20);

    println!("{}", host.transcript_jsonl());

    let _ = fs::remove_dir_all(&sandbox_root);
    Ok(())
}
