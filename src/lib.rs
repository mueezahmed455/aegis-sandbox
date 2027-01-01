pub mod wasm_vm;

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreopenGrant {
    pub virtual_prefix: PathBuf,
    pub host_root: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityManifest {
    pub max_memory_bytes: usize,
    pub fuel_limit: u64,
    pub allow_network: bool,
    pub allowed_preopens: Vec<PreopenGrant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
}

impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Trap,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Trap => "trap",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trap {
    OutOfFuel,
    OutOfMemory {
        requested: usize,
        used: usize,
        limit: usize,
    },
    MemoryOutOfBounds {
        address: u64,
        size: usize,
        memory_len: usize,
    },
}

impl Trap {
    pub fn label(&self) -> &'static str {
        match self {
            Self::OutOfFuel => "out_of_fuel",
            Self::OutOfMemory { .. } => "out_of_memory",
            Self::MemoryOutOfBounds { .. } => "memory_out_of_bounds",
        }
    }
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfFuel => write!(f, "trap: out of fuel"),
            Self::OutOfMemory {
                requested,
                used,
                limit,
            } => write!(
                f,
                "trap: out of memory (requested {requested}, used {used}, limit {limit})"
            ),
            Self::MemoryOutOfBounds {
                address,
                size,
                memory_len,
            } => write!(
                f,
                "trap: memory out of bounds (address {address}, size {size}, memory_len {memory_len})"
            ),
        }
    }
}

impl std::error::Error for Trap {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitStatus {
    Running,
    Exited(i32),
    Trapped(Trap),
}

impl ExitStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Running => "running".to_string(),
            Self::Exited(code) => format!("exited({code})"),
            Self::Trapped(trap) => format!("trapped({})", trap.label()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    PathDenied(String),
    ReadOnlyPreopen(String),
    NetworkDenied(String),
    Io(String),
    Trap(Trap),
    AlreadyTrapped(Trap),
    AlreadyExited(i32),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathDenied(msg) => write!(f, "path denied: {msg}"),
            Self::ReadOnlyPreopen(msg) => write!(f, "read-only preopen: {msg}"),
            Self::NetworkDenied(msg) => write!(f, "network denied: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Trap(trap) => write!(f, "{trap}"),
            Self::AlreadyTrapped(trap) => write!(f, "sandbox already trapped ({trap})"),
            Self::AlreadyExited(code) => write!(f, "sandbox already exited ({code})"),
        }
    }
}

impl std::error::Error for SandboxError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptEvent {
    pub seq: u64,
    pub call: String,
    pub target: String,
    pub decision: Decision,
    pub fuel_remaining: u64,
    pub exit_status: String,
    pub detail: String,
}

impl TranscriptEvent {
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"seq\":{},\"call\":\"{}\",\"target\":\"{}\",\"decision\":\"{}\",\"fuel_remaining\":{},\"exit_status\":\"{}\",\"detail\":\"{}\"}}",
            self.seq,
            escape_json(&self.call),
            escape_json(&self.target),
            self.decision.as_str(),
            self.fuel_remaining,
            escape_json(&self.exit_status),
            escape_json(&self.detail),
        )
    }
}

pub fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub struct SandboxHost {
    manifest: CapabilityManifest,
    fuel_remaining: u64,
    memory_used: usize,
    exit_status: ExitStatus,
    transcript: Vec<TranscriptEvent>,
}

impl SandboxHost {
    pub fn new(manifest: CapabilityManifest) -> Self {
        let fuel_remaining = manifest.fuel_limit;
        Self {
            manifest,
            fuel_remaining,
            memory_used: 0,
            exit_status: ExitStatus::Running,
            transcript: Vec::new(),
        }
    }

    pub fn fuel_remaining(&self) -> u64 {
        self.fuel_remaining
    }

    pub fn memory_used(&self) -> usize {
        self.memory_used
    }

    pub fn max_memory_bytes(&self) -> usize {
        self.manifest.max_memory_bytes
    }

    pub fn trap(&mut self, call: &str, target: impl Into<String>, trap: Trap) -> SandboxError {
        let target = target.into();
        if let Err(err) = self.ensure_running(call, &target) {
            return err;
        }
        self.exit_status = ExitStatus::Trapped(trap.clone());
        self.record(call, target, Decision::Trap, trap.to_string());
        SandboxError::Trap(trap)
    }

    pub fn exit_status(&self) -> &ExitStatus {
        &self.exit_status
    }

    pub fn transcript(&self) -> &[TranscriptEvent] {
        &self.transcript
    }

    pub fn transcript_jsonl(&self) -> String {
        self.transcript
            .iter()
            .map(TranscriptEvent::to_json_line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn consume_fuel(&mut self, units: u64) -> Result<(), SandboxError> {
        self.ensure_running("consume_fuel", &units.to_string())?;
        if units > self.fuel_remaining {
            self.fuel_remaining = 0;
            let trap = Trap::OutOfFuel;
            self.exit_status = ExitStatus::Trapped(trap.clone());
            self.record(
                "consume_fuel",
                units.to_string(),
                Decision::Trap,
                trap.to_string(),
            );
            return Err(SandboxError::Trap(trap));
        }
        self.fuel_remaining -= units;
        self.record(
            "consume_fuel",
            units.to_string(),
            Decision::Allow,
            format!("consumed {units} fuel"),
        );
        Ok(())
    }

    pub fn alloc(&mut self, bytes: usize) -> Result<usize, SandboxError> {
        self.ensure_running("alloc", &bytes.to_string())?;
        let next = self.memory_used.checked_add(bytes);
        match next {
            Some(total) if total <= self.manifest.max_memory_bytes => {
                self.memory_used = total;
                self.record(
                    "alloc",
                    bytes.to_string(),
                    Decision::Allow,
                    format!("used {total}/{} bytes", self.manifest.max_memory_bytes),
                );
                Ok(total)
            }
            _ => {
                let trap = Trap::OutOfMemory {
                    requested: bytes,
                    used: self.memory_used,
                    limit: self.manifest.max_memory_bytes,
                };
                self.exit_status = ExitStatus::Trapped(trap.clone());
                self.record("alloc", bytes.to_string(), Decision::Trap, trap.to_string());
                Err(SandboxError::Trap(trap))
            }
        }
    }

    pub fn check_network(&mut self, endpoint: &str) -> Result<(), SandboxError> {
        self.ensure_running("net_connect", endpoint)?;
        if self.manifest.allow_network {
            self.record(
                "net_connect",
                endpoint.to_string(),
                Decision::Allow,
                "network capability granted",
            );
            Ok(())
        } else {
            let err = SandboxError::NetworkDenied(endpoint.to_string());
            self.record("net_connect", endpoint.to_string(), Decision::Deny, err.to_string());
            Err(err)
        }
    }

    pub fn resolve_path(
        &mut self,
        virtual_path: impl AsRef<Path>,
        mode: AccessMode,
    ) -> Result<PathBuf, SandboxError> {
        let vpath = virtual_path.as_ref();
        let target = vpath.to_string_lossy().into_owned();
        let call = format!("path_{}", mode.as_str());
        self.ensure_running(&call, &target)?;

        match self.resolve_inner(vpath, mode) {
            Ok(host_path) => {
                self.record(
                    &call,
                    target,
                    Decision::Allow,
                    format!("resolved to {}", host_path.display()),
                );
                Ok(host_path)
            }
            Err(err) => {
                self.record(&call, target, Decision::Deny, err.to_string());
                Err(err)
            }
        }
    }

    pub fn read_file(&mut self, virtual_path: impl AsRef<Path>) -> Result<Vec<u8>, SandboxError> {
        let vpath = virtual_path.as_ref();
        let resolved = self.resolve_path(vpath, AccessMode::Read)?;
        let target = vpath.to_string_lossy().into_owned();
        match fs::read(&resolved) {
            Ok(bytes) => {
                self.record(
                    "fs_read",
                    target,
                    Decision::Allow,
                    format!("read {} bytes", bytes.len()),
                );
                Ok(bytes)
            }
            Err(err) => {
                let sb_err = SandboxError::Io(err.to_string());
                self.record("fs_read", target, Decision::Deny, sb_err.to_string());
                Err(sb_err)
            }
        }
    }

    pub fn finish(&mut self, code: i32) -> Result<(), SandboxError> {
        self.ensure_running("exit", &code.to_string())?;
        self.exit_status = ExitStatus::Exited(code);
        self.record(
            "exit",
            code.to_string(),
            Decision::Allow,
            format!("exited with status {code}"),
        );
        Ok(())
    }

    fn ensure_running(&mut self, call: &str, target: &str) -> Result<(), SandboxError> {
        match &self.exit_status {
            ExitStatus::Running => Ok(()),
            ExitStatus::Trapped(trap) => {
                let trap = trap.clone();
                self.record(
                    call,
                    target.to_string(),
                    Decision::Trap,
                    format!("ignored after {trap}"),
                );
                Err(SandboxError::AlreadyTrapped(trap))
            }
            ExitStatus::Exited(code) => {
                let code = *code;
                self.record(
                    call,
                    target.to_string(),
                    Decision::Deny,
                    format!("ignored after exit({code})"),
                );
                Err(SandboxError::AlreadyExited(code))
            }
        }
    }

    fn record(
        &mut self,
        call: &str,
        target: String,
        decision: Decision,
        detail: impl Into<String>,
    ) {
        let seq = (self.transcript.len() as u64) + 1;
        self.transcript.push(TranscriptEvent {
            seq,
            call: call.to_string(),
            target,
            decision,
            fuel_remaining: self.fuel_remaining,
            exit_status: self.exit_status.label(),
            detail: detail.into(),
        });
    }

    fn resolve_inner(&self, vpath: &Path, mode: AccessMode) -> Result<PathBuf, SandboxError> {
        let raw = vpath.to_string_lossy();
        if raw.is_empty() || raw.contains('\0') {
            return Err(SandboxError::PathDenied("empty or NUL path".to_string()));
        }
        if vpath.components().any(|c| matches!(c, Component::Prefix(_))) {
            return Err(SandboxError::PathDenied("path prefix not permitted".to_string()));
        }

        // Choose longest matching virtual prefix component-wise so nested read-only grants
        // override broader parents and `/sandbox2` never matches `/sandbox`.
        let matched = self
            .manifest
            .allowed_preopens
            .iter()
            .filter_map(|grant| {
                let prefix = normalize_prefix(&grant.virtual_prefix)?;
                let rel = vpath.strip_prefix(&prefix).ok()?;
                let depth = prefix.components().count();
                Some((depth, grant, rel))
            })
            .max_by_key(|(depth, _, _)| *depth);

        let Some((_, grant, raw_rel)) = matched else {
            return Err(SandboxError::PathDenied(format!(
                "outside allowed preopens: {raw}"
            )));
        };

        if mode == AccessMode::Write && grant.read_only {
            return Err(SandboxError::ReadOnlyPreopen(format!(
                "{raw} (under {})",
                grant.virtual_prefix.display()
            )));
        }

        let canon_root = canonicalize_with_tail(&grant.host_root)?;
        let clean_rel = normalize_within_root(&canon_root, raw_rel)?;
        let candidate = canon_root.join(clean_rel);
        let resolved = canonicalize_with_tail(&candidate)?;

        if !resolved.starts_with(&canon_root) {
            return Err(SandboxError::PathDenied(format!(
                "escaped host root: {raw}"
            )));
        }

        Ok(resolved)
    }
}

fn normalize_prefix(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::ParentDir => return None,
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn normalize_within_root(host_root: &Path, rel: &Path) -> Result<PathBuf, SandboxError> {
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                if stack.is_empty() {
                    return Err(SandboxError::PathDenied(
                        "traversal above preopen root".to_string(),
                    ));
                }
                // Refuse popping across a symlink so lexical `..` cannot bypass symlink targets.
                let partial = stack.iter().fold(host_root.to_path_buf(), |acc, s| acc.join(s));
                if fs::symlink_metadata(&partial)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(SandboxError::PathDenied(
                        "parent traversal through symlink".to_string(),
                    ));
                }
                stack.pop();
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::PathDenied(
                    "unexpected root or prefix component".to_string(),
                ));
            }
        }
    }
    Ok(stack.into_iter().collect())
}

fn canonicalize_with_tail(candidate: &Path) -> Result<PathBuf, SandboxError> {
    let mut existing = candidate.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match fs::canonicalize(&existing) {
            Ok(mut canon) => {
                for seg in tail.into_iter().rev() {
                    canon.push(seg);
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&existing)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(SandboxError::PathDenied(format!(
                        "dangling symlink rejected: {}",
                        existing.display()
                    )));
                }
                let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
                    return Err(SandboxError::PathDenied(format!(
                        "cannot canonicalize {}",
                        candidate.display()
                    )));
                };
                tail.push(name);
                if !existing.pop() {
                    return Err(SandboxError::PathDenied(format!(
                        "cannot canonicalize {}",
                        candidate.display()
                    )));
                }
            }
            Err(err) => {
                return Err(SandboxError::PathDenied(format!(
                    "cannot canonicalize {}: {err}",
                    existing.display()
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos();
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aegis-sandbox-{label}-{}-{nanos}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base_manifest(root: &Path, read_only: bool) -> CapabilityManifest {
        CapabilityManifest {
            max_memory_bytes: 1024,
            fuel_limit: 100,
            allow_network: false,
            allowed_preopens: vec![PreopenGrant {
                virtual_prefix: PathBuf::from("/sandbox"),
                host_root: root.to_path_buf(),
                read_only,
            }],
        }
    }

    #[test]
    fn valid_read_and_nonexistent_file_resolve_inside_root() {
        let dir = TempDir::new("valid");
        let file = dir.path().join("hello.txt");
        fs::write(&file, b"ok").expect("write fixture");

        let mut host = SandboxHost::new(base_manifest(dir.path(), false));
        let bytes = host.read_file("/sandbox/hello.txt").expect("read allowed");
        assert_eq!(bytes, b"ok");

        let canon_root = fs::canonicalize(dir.path()).expect("canonical root");
        let new_file = host
            .resolve_path("/sandbox/nested/new.txt", AccessMode::Write)
            .expect("non-existent target inside root should resolve");
        assert_eq!(new_file, canon_root.join("nested/new.txt"));
        assert!(new_file.starts_with(&canon_root));

        let sub_collapsed = host
            .resolve_path("/sandbox/sub/../hello.txt", AccessMode::Read)
            .expect("in-bounds normalization allowed");
        assert_eq!(sub_collapsed, canon_root.join("hello.txt"));

        // Non-existent host_root under a symlinked parent (e.g. /var -> /private/var on macOS).
        let uncreated_root = dir.path().join("future-root");
        let mut uncreated_host = SandboxHost::new(base_manifest(&uncreated_root, false));
        let resolved = uncreated_host
            .resolve_path("/sandbox/out.txt", AccessMode::Write)
            .expect("target inside non-existent host_root should resolve");
        assert_eq!(resolved, canon_root.join("future-root/out.txt"));
    }

    #[test]
    fn blocks_path_traversal_and_absolute_escapes() {
        let dir = TempDir::new("traversal");
        let mut host = SandboxHost::new(base_manifest(dir.path(), false));

        for bad in [
            "../../etc/passwd",
            "/sandbox/../../etc/passwd",
            "/sandbox/a/../../etc/passwd",
            "/etc/passwd",
            "/sandbox\0/hello.txt",
            "",
        ] {
            let err = host
                .resolve_path(bad, AccessMode::Read)
                .expect_err("escape must be denied");
            assert!(matches!(err, SandboxError::PathDenied(_)), "got {err:?} for {bad:?}");
        }
    }

    #[test]
    fn blocks_sibling_prefix_confusion() {
        let root = TempDir::new("root");
        let sibling = PathBuf::from(format!("{}2", root.path().display()));
        fs::create_dir_all(&sibling).expect("create sibling dir");
        let sibling_file = sibling.join("secret.txt");
        fs::write(&sibling_file, b"nope").expect("write sibling");

        let mut host = SandboxHost::new(CapabilityManifest {
            max_memory_bytes: 1024,
            fuel_limit: 50,
            allow_network: false,
            allowed_preopens: vec![PreopenGrant {
                virtual_prefix: root.path().to_path_buf(),
                host_root: root.path().to_path_buf(),
                read_only: false,
            }],
        });

        let err = host
            .resolve_path(&sibling_file, AccessMode::Read)
            .expect_err("sibling prefix must not match");
        assert!(matches!(err, SandboxError::PathDenied(_)));

        let _ = fs::remove_dir_all(&sibling);
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escape_and_symlink_parent_traversal() {
        use std::os::unix::fs::symlink;

        let root = TempDir::new("symroot");
        let outside = TempDir::new("symoutside");
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"secret").expect("write secret");

        let link = root.path().join("escape.txt");
        symlink(&secret, &link).expect("symlink file");

        let dir_link = root.path().join("dirlink");
        symlink(outside.path(), &dir_link).expect("symlink dir");

        let dangling = root.path().join("dangling.txt");
        symlink(outside.path().join("missing.txt"), &dangling).expect("dangling symlink");

        let mut host = SandboxHost::new(base_manifest(root.path(), false));

        for bad in [
            "/sandbox/escape.txt",
            "/sandbox/dirlink/../allowed.txt",
            "/sandbox/dangling.txt",
        ] {
            let err = host
                .resolve_path(bad, AccessMode::Read)
                .expect_err("symlink escape must fail");
            assert!(matches!(err, SandboxError::PathDenied(_)), "got {err:?} for {bad}");
        }
    }

    #[test]
    fn denies_write_on_read_only_preopen_and_prefers_longest_prefix() {
        let rw = TempDir::new("rw");
        let ro = TempDir::new("ro");
        let mut host = SandboxHost::new(CapabilityManifest {
            max_memory_bytes: 1024,
            fuel_limit: 50,
            allow_network: false,
            allowed_preopens: vec![
                PreopenGrant {
                    virtual_prefix: PathBuf::from("/sandbox"),
                    host_root: rw.path().to_path_buf(),
                    read_only: false,
                },
                PreopenGrant {
                    virtual_prefix: PathBuf::from("/sandbox/ro"),
                    host_root: ro.path().to_path_buf(),
                    read_only: true,
                },
            ],
        });

        assert!(host.resolve_path("/sandbox/ok.txt", AccessMode::Write).is_ok());
        assert!(host.resolve_path("/sandbox/ro/ok.txt", AccessMode::Read).is_ok());
        let err = host
            .resolve_path("/sandbox/ro/nope.txt", AccessMode::Write)
            .expect_err("write must fail on read-only grant");
        assert!(matches!(err, SandboxError::ReadOnlyPreopen(_)));
    }

    #[test]
    fn network_is_denied_by_default_and_allowed_when_granted() {
        let mut denied = SandboxHost::new(CapabilityManifest::default());
        assert!(matches!(
            denied.check_network("https://example.com"),
            Err(SandboxError::NetworkDenied(_))
        ));

        let mut allowed = SandboxHost::new(CapabilityManifest {
            allow_network: true,
            ..CapabilityManifest::default()
        });
        assert!(allowed.check_network("https://example.com").is_ok());
    }

    #[test]
    fn memory_cap_traps_on_overflow_and_exceeding_limit() {
        let mut host = SandboxHost::new(CapabilityManifest {
            max_memory_bytes: 64,
            fuel_limit: 10,
            ..CapabilityManifest::default()
        });

        assert_eq!(host.alloc(40).unwrap(), 40);
        assert_eq!(host.alloc(24).unwrap(), 64);

        let err = host.alloc(1).expect_err("exceeding cap must trap");
        assert!(matches!(
            err,
            SandboxError::Trap(Trap::OutOfMemory {
                requested: 1,
                used: 64,
                limit: 64
            })
        ));
        assert!(matches!(
            host.exit_status(),
            ExitStatus::Trapped(Trap::OutOfMemory { .. })
        ));
        assert!(matches!(
            host.alloc(0),
            Err(SandboxError::AlreadyTrapped(Trap::OutOfMemory { .. }))
        ));

        let mut overflow_host = SandboxHost::new(CapabilityManifest {
            max_memory_bytes: usize::MAX,
            ..CapabilityManifest::default()
        });
        assert_eq!(overflow_host.alloc(10).unwrap(), 10);
        assert!(matches!(
            overflow_host.alloc(usize::MAX),
            Err(SandboxError::Trap(Trap::OutOfMemory { .. }))
        ));
    }

    #[test]
    fn fuel_watchdog_traps_deterministically() {
        let mut host = SandboxHost::new(CapabilityManifest {
            fuel_limit: 10,
            ..CapabilityManifest::default()
        });

        assert!(host.consume_fuel(6).is_ok());
        assert_eq!(host.fuel_remaining(), 4);
        assert!(host.consume_fuel(4).is_ok());
        assert_eq!(host.fuel_remaining(), 0);

        let err = host.consume_fuel(1).expect_err("zero fuel must trap");
        assert_eq!(err, SandboxError::Trap(Trap::OutOfFuel));
        assert_eq!(host.exit_status(), &ExitStatus::Trapped(Trap::OutOfFuel));
        assert!(matches!(
            host.check_network("https://example.com"),
            Err(SandboxError::AlreadyTrapped(Trap::OutOfFuel))
        ));
    }

    #[test]
    fn jsonl_escapes_quotes_backslashes_newlines_and_controls() {
        let event = TranscriptEvent {
            seq: 7,
            call: "path_read".to_string(),
            target: "/sandbox/a\"b\\c\nd\re\tf\u{00}\u{1f}".to_string(),
            decision: Decision::Deny,
            fuel_remaining: 42,
            exit_status: "running".to_string(),
            detail: "bad \"path\"\nline2".to_string(),
        };

        let line = event.to_json_line();
        assert!(!line.contains('\n'), "JSONL line must not contain raw newline");
        assert!(!line.contains('\r'), "JSONL line must not contain raw CR");
        assert!(line.contains(r#""seq":7"#));
        assert!(line.contains(r#""decision":"deny""#));
        assert!(line.contains(r#""fuel_remaining":42"#));
        assert!(line.contains(r#""exit_status":"running""#));
        assert!(line.contains(r#"a\"b\\c\nd\re\tf\u0000\u001f"#));
        assert!(line.contains(r#"bad \"path\"\nline2"#));
    }
}
