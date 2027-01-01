// shortcut: MVP i32-only WebAssembly 1.0 subset (no i64/f32/f64, tables, globals, or WASI);
// upgrade when multi-type or full WASI guest modules are needed.

use std::collections::HashMap;
use std::fmt;

use crate::{SandboxError, SandboxHost, Trap};

pub const WASM_MAGIC: [u8; 4] = *b"\0asm";
pub const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
pub const WASM_PAGE_SIZE: usize = 65_536;
const MAX_WASM_PAGES: u32 = 65_536;
const MAX_LOCALS: usize = 4_096;
const MAX_STACK_DEPTH: usize = 4_096;
const MAX_CALL_DEPTH: usize = 256;

const VALTYPE_I32: u8 = 0x7f;
const BLOCKTYPE_VOID: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmError {
    Parse(String),
    Validation(String),
    Runtime(String),
    Sandbox(SandboxError),
}

impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(msg) => write!(f, "wasm parse error: {msg}"),
            Self::Validation(msg) => write!(f, "wasm validation error: {msg}"),
            Self::Runtime(msg) => write!(f, "wasm runtime error: {msg}"),
            Self::Sandbox(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WasmError {}

impl From<SandboxError> for WasmError {
    fn from(err: SandboxError) -> Self {
        Self::Sandbox(err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncType {
    pub param_count: usize,
    pub result_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostImport {
    FsRead,
    NetConnect,
}

#[derive(Debug, Clone)]
struct ImportFunc {
    type_idx: usize,
    kind: HostImport,
}

#[derive(Debug, Clone)]
struct DefinedFunc {
    type_idx: usize,
    declared_locals: usize,
    code: Vec<Instr>,
}

#[derive(Debug, Clone)]
struct DataSegment {
    offset: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instr {
    Block { arity: usize, end_pc: usize },
    Loop { end_pc: usize },
    End,
    Br(u32),
    BrIf(u32),
    Return,
    Call(u32),
    Drop,
    LocalGet(u32),
    LocalSet(u32),
    I32Load { offset: u32 },
    I32Store { offset: u32 },
    I32Const(i32),
    I32Eqz,
    I32Eq,
    I32LtS,
    I32Add,
    I32Sub,
    I32Mul,
}

#[derive(Debug, Clone)]
pub struct WasmModule {
    types: Vec<FuncType>,
    imports: Vec<ImportFunc>,
    funcs: Vec<DefinedFunc>,
    memory_initial_pages: Option<u32>,
    exports: HashMap<String, usize>,
    data_segments: Vec<DataSegment>,
}

impl WasmModule {
    pub fn parse(bytes: &[u8]) -> Result<Self, WasmError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.read_bytes(4)?;
        if magic != WASM_MAGIC {
            return Err(WasmError::Parse("invalid wasm magic header".to_string()));
        }
        let version = reader.read_bytes(4)?;
        if version != WASM_VERSION {
            return Err(WasmError::Parse(format!(
                "unsupported wasm version: {version:?}"
            )));
        }

        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut memory_initial_pages: Option<u32> = None;
        let mut raw_exports = Vec::new();
        let mut bodies = Vec::new();
        let mut data_segments = Vec::new();
        let mut last_section_id: u8 = 0;

        while !reader.is_eof() {
            let section_id = reader.read_u8()?;
            let section_size = reader.read_u32_leb()? as usize;
            let payload = reader.read_bytes(section_size)?;

            if section_id == 0 {
                continue;
            }
            if section_id <= last_section_id {
                return Err(WasmError::Parse(format!(
                    "out-of-order or duplicate section id {section_id}"
                )));
            }
            last_section_id = section_id;

            let mut sec = Reader::new(payload);
            match section_id {
                1 => types = parse_type_section(&mut sec)?,
                2 => imports = parse_import_section(&mut sec, &types)?,
                3 => func_type_indices = parse_function_section(&mut sec, types.len())?,
                5 => memory_initial_pages = parse_memory_section(&mut sec)?,
                7 => raw_exports = parse_export_section(&mut sec)?,
                10 => bodies = parse_code_section(&mut sec)?,
                11 => data_segments = parse_data_section(&mut sec)?,
                other => {
                    return Err(WasmError::Parse(format!(
                        "unsupported wasm section id {other}"
                    )));
                }
            }
            if !sec.is_eof() {
                return Err(WasmError::Parse(format!(
                    "trailing bytes in section {section_id}"
                )));
            }
        }

        if func_type_indices.len() != bodies.len() {
            return Err(WasmError::Validation(format!(
                "function section count ({}) != code section count ({})",
                func_type_indices.len(),
                bodies.len()
            )));
        }

        let total_funcs = imports.len() + func_type_indices.len();
        let mut funcs = Vec::with_capacity(func_type_indices.len());
        for (type_idx, (declared_locals, code)) in func_type_indices.into_iter().zip(bodies) {
            let param_count = types[type_idx].param_count;
            let total_locals = param_count
                .checked_add(declared_locals)
                .filter(|&n| n <= MAX_LOCALS)
                .ok_or_else(|| WasmError::Validation("local count exceeds limit".to_string()))?;
            validate_code(&code, total_locals, total_funcs, memory_initial_pages.is_some())?;
            funcs.push(DefinedFunc {
                type_idx,
                declared_locals,
                code,
            });
        }

        let mut exports = HashMap::new();
        for (name, kind, idx) in raw_exports {
            match kind {
                0x00 => {
                    if idx >= total_funcs {
                        return Err(WasmError::Validation(format!(
                            "exported function index {idx} out of range"
                        )));
                    }
                    if exports.insert(name.clone(), idx).is_some() {
                        return Err(WasmError::Validation(format!("duplicate export '{name}'")));
                    }
                }
                0x02 => {
                    if memory_initial_pages.is_none() || idx != 0 {
                        return Err(WasmError::Validation(format!(
                            "exported memory index {idx} out of range"
                        )));
                    }
                }
                other => {
                    return Err(WasmError::Parse(format!(
                        "unsupported export kind 0x{other:02x}"
                    )));
                }
            }
        }

        if !data_segments.is_empty() && memory_initial_pages.is_none() {
            return Err(WasmError::Validation(
                "data segment present without memory section".to_string(),
            ));
        }

        Ok(Self {
            types,
            imports,
            funcs,
            memory_initial_pages,
            exports,
            data_segments,
        })
    }

    pub fn export_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.exports.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }
}

pub struct WasmInstance {
    module: WasmModule,
    memory: Vec<u8>,
}

impl WasmInstance {
    pub fn instantiate(module: WasmModule, host: &mut SandboxHost) -> Result<Self, WasmError> {
        let initial_pages = module.memory_initial_pages.unwrap_or(0) as usize;
        let initial_bytes = initial_pages
            .checked_mul(WASM_PAGE_SIZE)
            .ok_or_else(|| WasmError::Validation("linear memory size overflow".to_string()))?;

        // Charge host memory cap before allocating linear memory bytes.
        if initial_bytes > 0 {
            host.alloc(initial_bytes)?;
        }

        let mut memory = vec![0u8; initial_bytes];
        for seg in &module.data_segments {
            let start = seg.offset as usize;
            let end = start.checked_add(seg.bytes.len());
            match end {
                Some(end) if end <= memory.len() => {
                    memory[start..end].copy_from_slice(&seg.bytes);
                }
                _ => {
                    return Err(host
                        .trap(
                            "wasm_data_init",
                            format!("offset={}", seg.offset),
                            Trap::MemoryOutOfBounds {
                                address: u64::from(seg.offset),
                                size: seg.bytes.len(),
                                memory_len: memory.len(),
                            },
                        )
                        .into());
                }
            }
        }

        Ok(Self { module, memory })
    }

    pub fn memory(&self) -> &[u8] {
        &self.memory
    }

    pub fn call(
        &mut self,
        export_name: &str,
        args: &[i32],
        host: &mut SandboxHost,
    ) -> Result<Option<i32>, WasmError> {
        let func_idx = *self
            .module
            .exports
            .get(export_name)
            .ok_or_else(|| WasmError::Runtime(format!("export '{export_name}' not found")))?;
        self.call_func(func_idx, args, host, 0)
    }

    fn func_type(&self, func_idx: usize) -> Result<&FuncType, WasmError> {
        let type_idx = if func_idx < self.module.imports.len() {
            self.module.imports[func_idx].type_idx
        } else {
            let defined_idx = func_idx - self.module.imports.len();
            self.module
                .funcs
                .get(defined_idx)
                .ok_or_else(|| WasmError::Runtime(format!("function index {func_idx} out of bounds")))?
                .type_idx
        };
        Ok(&self.module.types[type_idx])
    }

    fn call_func(
        &mut self,
        func_idx: usize,
        args: &[i32],
        host: &mut SandboxHost,
        depth: usize,
    ) -> Result<Option<i32>, WasmError> {
        if depth >= MAX_CALL_DEPTH {
            return Err(WasmError::Runtime("call stack depth exceeded".to_string()));
        }

        let (param_count, result_count) = {
            let ty = self.func_type(func_idx)?;
            (ty.param_count, ty.result_count)
        };
        if args.len() != param_count {
            return Err(WasmError::Runtime(format!(
                "argument count mismatch: expected {param_count}, got {}",
                args.len()
            )));
        }

        if func_idx < self.module.imports.len() {
            let kind = self.module.imports[func_idx].kind;
            return self.call_host_import(kind, args, host);
        }

        let defined_idx = func_idx - self.module.imports.len();
        let declared_locals = self.module.funcs[defined_idx].declared_locals;
        let code_len = self.module.funcs[defined_idx].code.len();

        let mut locals = Vec::with_capacity(param_count + declared_locals);
        locals.extend_from_slice(args);
        locals.resize(param_count + declared_locals, 0);

        let mut stack: Vec<i32> = Vec::new();
        let mut labels: Vec<Label> = vec![Label {
            kind: LabelKind::Function,
            branch_arity: result_count,
            stack_height: 0,
            target_pc: code_len,
        }];
        let mut pc: usize = 0;

        while pc < code_len {
            host.consume_fuel(1)?;
            let instr = self.module.funcs[defined_idx].code[pc];
            match instr {
                Instr::Block { arity, end_pc } => {
                    labels.push(Label {
                        kind: LabelKind::Block,
                        branch_arity: arity,
                        stack_height: stack.len(),
                        target_pc: end_pc + 1,
                    });
                    pc += 1;
                }
                Instr::Loop { .. } => {
                    labels.push(Label {
                        kind: LabelKind::Loop,
                        branch_arity: 0,
                        stack_height: stack.len(),
                        target_pc: pc + 1,
                    });
                    pc += 1;
                }
                Instr::End => {
                    let label = labels
                        .pop()
                        .ok_or_else(|| WasmError::Runtime("label stack underflow".to_string()))?;
                    if label.kind == LabelKind::Function {
                        return pop_func_result(&mut stack, result_count);
                    }
                    pc += 1;
                }
                Instr::Br(rel_depth) => {
                    if let Some(res) = branch_to(&mut labels, &mut stack, rel_depth, &mut pc)? {
                        return Ok(res);
                    }
                }
                Instr::BrIf(rel_depth) => {
                    let cond = pop_i32(&mut stack)?;
                    if cond != 0 {
                        if let Some(res) = branch_to(&mut labels, &mut stack, rel_depth, &mut pc)? {
                            return Ok(res);
                        }
                    } else {
                        pc += 1;
                    }
                }
                Instr::Return => {
                    return pop_func_result(&mut stack, result_count);
                }
                Instr::Call(callee_idx) => {
                    let callee = callee_idx as usize;
                    let callee_params = self.func_type(callee)?.param_count;
                    if stack.len() < callee_params {
                        return Err(WasmError::Runtime("value stack underflow".to_string()));
                    }
                    let call_args = stack.split_off(stack.len() - callee_params);
                    if let Some(ret) = self.call_func(callee, &call_args, host, depth + 1)? {
                        push_i32(&mut stack, ret)?;
                    }
                    pc += 1;
                }
                Instr::Drop => {
                    pop_i32(&mut stack)?;
                    pc += 1;
                }
                Instr::LocalGet(idx) => {
                    let val = *locals
                        .get(idx as usize)
                        .ok_or_else(|| WasmError::Runtime(format!("local {idx} out of bounds")))?;
                    push_i32(&mut stack, val)?;
                    pc += 1;
                }
                Instr::LocalSet(idx) => {
                    let val = pop_i32(&mut stack)?;
                    let slot = locals
                        .get_mut(idx as usize)
                        .ok_or_else(|| WasmError::Runtime(format!("local {idx} out of bounds")))?;
                    *slot = val;
                    pc += 1;
                }
                Instr::I32Load { offset } => {
                    let base = pop_i32(&mut stack)? as u32;
                    let val = self.load_i32(base, offset, host)?;
                    push_i32(&mut stack, val)?;
                    pc += 1;
                }
                Instr::I32Store { offset } => {
                    let val = pop_i32(&mut stack)?;
                    let base = pop_i32(&mut stack)? as u32;
                    self.store_i32(base, offset, val, host)?;
                    pc += 1;
                }
                Instr::I32Const(v) => {
                    push_i32(&mut stack, v)?;
                    pc += 1;
                }
                Instr::I32Eqz => {
                    let v = pop_i32(&mut stack)?;
                    push_i32(&mut stack, i32::from(v == 0))?;
                    pc += 1;
                }
                Instr::I32Eq => {
                    let rhs = pop_i32(&mut stack)?;
                    let lhs = pop_i32(&mut stack)?;
                    push_i32(&mut stack, i32::from(lhs == rhs))?;
                    pc += 1;
                }
                Instr::I32LtS => {
                    let rhs = pop_i32(&mut stack)?;
                    let lhs = pop_i32(&mut stack)?;
                    push_i32(&mut stack, i32::from(lhs < rhs))?;
                    pc += 1;
                }
                Instr::I32Add => {
                    let rhs = pop_i32(&mut stack)?;
                    let lhs = pop_i32(&mut stack)?;
                    push_i32(&mut stack, lhs.wrapping_add(rhs))?;
                    pc += 1;
                }
                Instr::I32Sub => {
                    let rhs = pop_i32(&mut stack)?;
                    let lhs = pop_i32(&mut stack)?;
                    push_i32(&mut stack, lhs.wrapping_sub(rhs))?;
                    pc += 1;
                }
                Instr::I32Mul => {
                    let rhs = pop_i32(&mut stack)?;
                    let lhs = pop_i32(&mut stack)?;
                    push_i32(&mut stack, lhs.wrapping_mul(rhs))?;
                    pc += 1;
                }
            }
        }

        pop_func_result(&mut stack, result_count)
    }

    fn call_host_import(
        &self,
        kind: HostImport,
        args: &[i32],
        host: &mut SandboxHost,
    ) -> Result<Option<i32>, WasmError> {
        let ptr = args[0] as u32;
        let len = args[1] as u32;
        let raw = self.read_memory_slice(ptr, len, host)?;
        let Ok(text) = std::str::from_utf8(raw) else {
            return Ok(Some(-1));
        };

        let result = match kind {
            HostImport::FsRead => match host.read_file(text) {
                Ok(bytes) => i32::try_from(bytes.len()).unwrap_or(i32::MAX),
                Err(err @ (SandboxError::Trap(_) | SandboxError::AlreadyTrapped(_))) => {
                    return Err(err.into());
                }
                Err(_) => -1,
            },
            HostImport::NetConnect => match host.check_network(text) {
                Ok(()) => 0,
                Err(err @ (SandboxError::Trap(_) | SandboxError::AlreadyTrapped(_))) => {
                    return Err(err.into());
                }
                Err(_) => -1,
            },
        };
        Ok(Some(result))
    }

    fn read_memory_slice(
        &self,
        ptr: u32,
        len: u32,
        host: &mut SandboxHost,
    ) -> Result<&[u8], WasmError> {
        let addr = u64::from(ptr);
        let size = len as usize;
        let start = ptr as usize;
        let end = start.checked_add(size);
        match end {
            Some(end) if end <= self.memory.len() => Ok(&self.memory[start..end]),
            _ => Err(host
                .trap(
                    "wasm_mem_read",
                    format!("ptr={ptr},len={len}"),
                    Trap::MemoryOutOfBounds {
                        address: addr,
                        size,
                        memory_len: self.memory.len(),
                    },
                )
                .into()),
        }
    }

    fn load_i32(&self, base: u32, offset: u32, host: &mut SandboxHost) -> Result<i32, WasmError> {
        let ea = u64::from(base) + u64::from(offset);
        let end = ea.checked_add(4);
        match end {
            Some(end) if end <= self.memory.len() as u64 => {
                let start = ea as usize;
                let mut buf = [0u8; 4];
                buf.copy_from_slice(&self.memory[start..start + 4]);
                Ok(i32::from_le_bytes(buf))
            }
            _ => Err(host
                .trap(
                    "i32.load",
                    format!("addr={ea}"),
                    Trap::MemoryOutOfBounds {
                        address: ea,
                        size: 4,
                        memory_len: self.memory.len(),
                    },
                )
                .into()),
        }
    }

    fn store_i32(
        &mut self,
        base: u32,
        offset: u32,
        val: i32,
        host: &mut SandboxHost,
    ) -> Result<(), WasmError> {
        let ea = u64::from(base) + u64::from(offset);
        let end = ea.checked_add(4);
        match end {
            Some(end) if end <= self.memory.len() as u64 => {
                let start = ea as usize;
                self.memory[start..start + 4].copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
            _ => Err(host
                .trap(
                    "i32.store",
                    format!("addr={ea}"),
                    Trap::MemoryOutOfBounds {
                        address: ea,
                        size: 4,
                        memory_len: self.memory.len(),
                    },
                )
                .into()),
        }
    }
}

pub fn run_export(
    wasm_bytes: &[u8],
    export_name: &str,
    args: &[i32],
    host: &mut SandboxHost,
) -> Result<Option<i32>, WasmError> {
    let module = WasmModule::parse(wasm_bytes)?;
    let mut instance = WasmInstance::instantiate(module, host)?;
    instance.call(export_name, args, host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelKind {
    Function,
    Block,
    Loop,
}

#[derive(Debug, Clone, Copy)]
struct Label {
    kind: LabelKind,
    branch_arity: usize,
    stack_height: usize,
    target_pc: usize,
}

fn push_i32(stack: &mut Vec<i32>, val: i32) -> Result<(), WasmError> {
    if stack.len() >= MAX_STACK_DEPTH {
        return Err(WasmError::Runtime("value stack overflow".to_string()));
    }
    stack.push(val);
    Ok(())
}

fn pop_i32(stack: &mut Vec<i32>) -> Result<i32, WasmError> {
    stack
        .pop()
        .ok_or_else(|| WasmError::Runtime("value stack underflow".to_string()))
}

fn pop_func_result(stack: &mut Vec<i32>, result_count: usize) -> Result<Option<i32>, WasmError> {
    match result_count {
        0 => Ok(None),
        1 => Ok(Some(pop_i32(stack)?)),
        n => Err(WasmError::Validation(format!(
            "unsupported multi-value return count {n}"
        ))),
    }
}

fn branch_to(
    labels: &mut Vec<Label>,
    stack: &mut Vec<i32>,
    rel_depth: u32,
    pc: &mut usize,
) -> Result<Option<Option<i32>>, WasmError> {
    let depth = rel_depth as usize;
    if depth >= labels.len() {
        return Err(WasmError::Runtime(format!(
            "branch depth {depth} out of range"
        )));
    }
    let target_idx = labels.len() - 1 - depth;
    let target = labels[target_idx];

    let carry = if target.branch_arity == 1 {
        Some(pop_i32(stack)?)
    } else {
        None
    };

    if target.kind == LabelKind::Function {
        return Ok(Some(carry));
    }

    if stack.len() < target.stack_height {
        return Err(WasmError::Runtime("corrupted value stack height".to_string()));
    }
    stack.truncate(target.stack_height);
    if let Some(val) = carry {
        stack.push(val);
    }

    match target.kind {
        LabelKind::Loop => labels.truncate(target_idx + 1),
        LabelKind::Block => labels.truncate(target_idx),
        LabelKind::Function => unreachable!(),
    }
    *pc = target.target_pc;
    Ok(None)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, WasmError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| WasmError::Parse("unexpected EOF".to_string()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], WasmError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WasmError::Parse("length overflow".to_string()))?;
        if end > self.bytes.len() {
            return Err(WasmError::Parse("unexpected EOF".to_string()));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_str(&mut self) -> Result<String, WasmError> {
        let len = self.read_u32_leb()? as usize;
        let slice = self.read_bytes(len)?;
        std::str::from_utf8(slice)
            .map(ToString::to_string)
            .map_err(|_| WasmError::Parse("invalid UTF-8 string".to_string()))
    }

    fn read_u32_leb(&mut self) -> Result<u32, WasmError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            if shift == 28 && (byte & 0xf0) != 0 {
                return Err(WasmError::Parse("u32 LEB128 overflow".to_string()));
            }
            result |= u32::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(WasmError::Parse("u32 LEB128 too long".to_string()))
    }

    fn read_i32_leb(&mut self) -> Result<i32, WasmError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            if shift == 28 {
                if (byte & 0x80) != 0 {
                    return Err(WasmError::Parse("i32 LEB128 too long".to_string()));
                }
                let sign_bits = byte & 0x78;
                if sign_bits != 0x00 && sign_bits != 0x78 {
                    return Err(WasmError::Parse("i32 LEB128 overflow".to_string()));
                }
            }
            result |= u32::from(byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 32 && (byte & 0x40) != 0 {
                    result |= !0u32 << shift;
                }
                return Ok(result as i32);
            }
        }
        Err(WasmError::Parse("i32 LEB128 too long".to_string()))
    }
}

fn parse_valtype(byte: u8) -> Result<(), WasmError> {
    if byte == VALTYPE_I32 {
        Ok(())
    } else {
        Err(WasmError::Parse(format!(
            "unsupported valtype 0x{byte:02x} (only i32 is supported)"
        )))
    }
}

fn parse_type_section(sec: &mut Reader<'_>) -> Result<Vec<FuncType>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut types = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let form = sec.read_u8()?;
        if form != 0x60 {
            return Err(WasmError::Parse(format!("invalid functype marker 0x{form:02x}")));
        }
        let param_count = sec.read_u32_leb()? as usize;
        for _ in 0..param_count {
            parse_valtype(sec.read_u8()?)?;
        }
        let result_count = sec.read_u32_leb()? as usize;
        if result_count > 1 {
            return Err(WasmError::Validation(
                "MVP functions support at most 1 return value".to_string(),
            ));
        }
        for _ in 0..result_count {
            parse_valtype(sec.read_u8()?)?;
        }
        types.push(FuncType {
            param_count,
            result_count,
        });
    }
    Ok(types)
}

fn parse_import_section(
    sec: &mut Reader<'_>,
    types: &[FuncType],
) -> Result<Vec<ImportFunc>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut imports = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let module = sec.read_str()?;
        let name = sec.read_str()?;
        let desc = sec.read_u8()?;
        if desc != 0x00 {
            return Err(WasmError::Parse(format!(
                "unsupported import descriptor 0x{desc:02x}"
            )));
        }
        let type_idx = sec.read_u32_leb()? as usize;
        let ty = types
            .get(type_idx)
            .ok_or_else(|| WasmError::Validation(format!("import type index {type_idx} invalid")))?;

        let kind = match (module.as_str(), name.as_str()) {
            ("env", "fs_read") => HostImport::FsRead,
            ("env", "net_connect") => HostImport::NetConnect,
            _ => {
                return Err(WasmError::Validation(format!(
                    "unknown host import '{module}.{name}'"
                )));
            }
        };
        if ty.param_count != 2 || ty.result_count != 1 {
            return Err(WasmError::Validation(format!(
                "host import '{module}.{name}' must have signature (i32, i32) -> i32"
            )));
        }
        imports.push(ImportFunc { type_idx, kind });
    }
    Ok(imports)
}

fn parse_function_section(
    sec: &mut Reader<'_>,
    type_count: usize,
) -> Result<Vec<usize>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut indices = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let idx = sec.read_u32_leb()? as usize;
        if idx >= type_count {
            return Err(WasmError::Validation(format!(
                "function type index {idx} out of range"
            )));
        }
        indices.push(idx);
    }
    Ok(indices)
}

fn parse_memory_section(sec: &mut Reader<'_>) -> Result<Option<u32>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    if count == 0 {
        return Ok(None);
    }
    if count > 1 {
        return Err(WasmError::Validation(
            "MVP wasm supports at most one linear memory".to_string(),
        ));
    }
    let flags = sec.read_u8()?;
    let min_pages = sec.read_u32_leb()?;
    if min_pages > MAX_WASM_PAGES {
        return Err(WasmError::Validation(format!(
            "memory min pages {min_pages} exceeds 65536"
        )));
    }
    match flags {
        0x00 => {}
        0x01 => {
            let max_pages = sec.read_u32_leb()?;
            if max_pages > MAX_WASM_PAGES || max_pages < min_pages {
                return Err(WasmError::Validation(format!(
                    "invalid memory limits min={min_pages} max={max_pages}"
                )));
            }
        }
        other => {
            return Err(WasmError::Parse(format!(
                "invalid memory limit flags 0x{other:02x}"
            )));
        }
    }
    Ok(Some(min_pages))
}

fn parse_export_section(sec: &mut Reader<'_>) -> Result<Vec<(String, u8, usize)>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut exports = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let name = sec.read_str()?;
        let kind = sec.read_u8()?;
        let idx = sec.read_u32_leb()? as usize;
        exports.push((name, kind, idx));
    }
    Ok(exports)
}

fn parse_code_section(sec: &mut Reader<'_>) -> Result<Vec<(usize, Vec<Instr>)>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut bodies = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let body_size = sec.read_u32_leb()? as usize;
        let body_bytes = sec.read_bytes(body_size)?;
        let mut body = Reader::new(body_bytes);

        let local_decl_count = body.read_u32_leb()? as usize;
        let mut declared_locals: usize = 0;
        for _ in 0..local_decl_count {
            let repeat = body.read_u32_leb()? as usize;
            parse_valtype(body.read_u8()?)?;
            declared_locals = declared_locals
                .checked_add(repeat)
                .filter(|&n| n <= MAX_LOCALS)
                .ok_or_else(|| WasmError::Validation("local count exceeds limit".to_string()))?;
        }

        let instrs = parse_instructions(&mut body)?;
        if !body.is_eof() {
            return Err(WasmError::Parse(
                "trailing bytes after function end".to_string(),
            ));
        }
        bodies.push((declared_locals, instrs));
    }
    Ok(bodies)
}

fn parse_instructions(body: &mut Reader<'_>) -> Result<Vec<Instr>, WasmError> {
    enum ControlKind {
        Block,
        Loop,
    }
    let mut instrs = Vec::new();
    let mut control_stack: Vec<(ControlKind, usize)> = Vec::new();

    loop {
        let opcode = body.read_u8()?;
        match opcode {
            0x02 => {
                let arity = parse_blocktype(body.read_u8()?)?;
                let idx = instrs.len();
                control_stack.push((ControlKind::Block, idx));
                instrs.push(Instr::Block { arity, end_pc: 0 });
            }
            0x03 => {
                let _arity = parse_blocktype(body.read_u8()?)?;
                let idx = instrs.len();
                control_stack.push((ControlKind::Loop, idx));
                instrs.push(Instr::Loop { end_pc: 0 });
            }
            0x0b => {
                let end_idx = instrs.len();
                instrs.push(Instr::End);
                match control_stack.pop() {
                    Some((ControlKind::Block, start_idx)) => {
                        if let Instr::Block { end_pc, .. } = &mut instrs[start_idx] {
                            *end_pc = end_idx;
                        }
                    }
                    Some((ControlKind::Loop, start_idx)) => {
                        if let Instr::Loop { end_pc } = &mut instrs[start_idx] {
                            *end_pc = end_idx;
                        }
                    }
                    None => break,
                }
            }
            0x0c => {
                let depth = body.read_u32_leb()?;
                if depth as usize > control_stack.len() {
                    return Err(WasmError::Validation(format!(
                        "br depth {depth} exceeds active blocks"
                    )));
                }
                instrs.push(Instr::Br(depth));
            }
            0x0d => {
                let depth = body.read_u32_leb()?;
                if depth as usize > control_stack.len() {
                    return Err(WasmError::Validation(format!(
                        "br_if depth {depth} exceeds active blocks"
                    )));
                }
                instrs.push(Instr::BrIf(depth));
            }
            0x0f => instrs.push(Instr::Return),
            0x10 => instrs.push(Instr::Call(body.read_u32_leb()?)),
            0x1a => instrs.push(Instr::Drop),
            0x20 => instrs.push(Instr::LocalGet(body.read_u32_leb()?)),
            0x21 => instrs.push(Instr::LocalSet(body.read_u32_leb()?)),
            0x28 => {
                let align = body.read_u32_leb()?;
                if align > 2 {
                    return Err(WasmError::Validation("i32.load alignment > 2".to_string()));
                }
                let offset = body.read_u32_leb()?;
                instrs.push(Instr::I32Load { offset });
            }
            0x36 => {
                let align = body.read_u32_leb()?;
                if align > 2 {
                    return Err(WasmError::Validation("i32.store alignment > 2".to_string()));
                }
                let offset = body.read_u32_leb()?;
                instrs.push(Instr::I32Store { offset });
            }
            0x41 => instrs.push(Instr::I32Const(body.read_i32_leb()?)),
            0x45 => instrs.push(Instr::I32Eqz),
            0x46 => instrs.push(Instr::I32Eq),
            0x48 => instrs.push(Instr::I32LtS),
            0x6a => instrs.push(Instr::I32Add),
            0x6b => instrs.push(Instr::I32Sub),
            0x6c => instrs.push(Instr::I32Mul),
            other => {
                return Err(WasmError::Parse(format!("unsupported opcode 0x{other:02x}")));
            }
        }
    }

    Ok(instrs)
}

fn parse_blocktype(byte: u8) -> Result<usize, WasmError> {
    match byte {
        BLOCKTYPE_VOID => Ok(0),
        VALTYPE_I32 => Ok(1),
        other => Err(WasmError::Parse(format!(
            "unsupported blocktype 0x{other:02x}"
        ))),
    }
}

fn parse_data_section(sec: &mut Reader<'_>) -> Result<Vec<DataSegment>, WasmError> {
    let count = sec.read_u32_leb()? as usize;
    let mut segments = Vec::with_capacity(count.min(sec.remaining()));
    for _ in 0..count {
        let flags = sec.read_u32_leb()?;
        if flags != 0 {
            return Err(WasmError::Parse(format!(
                "unsupported data segment flags {flags}"
            )));
        }
        let op = sec.read_u8()?;
        if op != 0x41 {
            return Err(WasmError::Parse(
                "data segment offset must begin with i32.const".to_string(),
            ));
        }
        let offset = sec.read_i32_leb()? as u32;
        if sec.read_u8()? != 0x0b {
            return Err(WasmError::Parse(
                "data segment offset expression missing end".to_string(),
            ));
        }
        let len = sec.read_u32_leb()? as usize;
        let bytes = sec.read_bytes(len)?.to_vec();
        segments.push(DataSegment { offset, bytes });
    }
    Ok(segments)
}

fn validate_code(
    code: &[Instr],
    total_locals: usize,
    total_funcs: usize,
    has_memory: bool,
) -> Result<(), WasmError> {
    for &instr in code {
        match instr {
            Instr::LocalGet(idx) | Instr::LocalSet(idx) if (idx as usize) >= total_locals => {
                return Err(WasmError::Validation(format!(
                    "local index {idx} out of range (locals={total_locals})"
                )));
            }
            Instr::Call(idx) if (idx as usize) >= total_funcs => {
                return Err(WasmError::Validation(format!(
                    "call target index {idx} out of range (funcs={total_funcs})"
                )));
            }
            Instr::I32Load { .. } | Instr::I32Store { .. } if !has_memory => {
                return Err(WasmError::Validation(
                    "memory instruction without declared memory".to_string(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Minimal WebAssembly 1.0 binary encoder for tests and demos.
pub mod wasm_builder {
    use super::{VALTYPE_I32, WASM_MAGIC, WASM_VERSION};

    pub fn encode_u32(mut val: u32, out: &mut Vec<u8>) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    pub fn encode_i32(mut val: i32, out: &mut Vec<u8>) {
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn encode_str(s: &str, out: &mut Vec<u8>) {
        encode_u32(s.len() as u32, out);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
        out.push(id);
        encode_u32(payload.len() as u32, out);
        out.extend_from_slice(payload);
    }

    fn encode_body(i32_locals: u32, instrs: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        if i32_locals > 0 {
            encode_u32(1, &mut inner);
            encode_u32(i32_locals, &mut inner);
            inner.push(VALTYPE_I32);
        } else {
            encode_u32(0, &mut inner);
        }
        inner.extend_from_slice(instrs);
        inner.push(0x0b); // function end

        let mut body = Vec::new();
        encode_u32(inner.len() as u32, &mut body);
        body.extend_from_slice(&inner);
        body
    }

    pub struct ModuleBuilder {
        types: Vec<(usize, usize)>,
        imports: Vec<(String, String, u32)>,
        funcs: Vec<(u32, u32, Vec<u8>)>,
        memory_pages: Option<u32>,
        exports: Vec<(String, u32)>,
        data: Vec<(u32, Vec<u8>)>,
    }

    impl Default for ModuleBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ModuleBuilder {
        pub fn new() -> Self {
            Self {
                types: Vec::new(),
                imports: Vec::new(),
                funcs: Vec::new(),
                memory_pages: None,
                exports: Vec::new(),
                data: Vec::new(),
            }
        }

        pub fn add_type(&mut self, params: usize, results: usize) -> u32 {
            let idx = self.types.len() as u32;
            self.types.push((params, results));
            idx
        }

        pub fn add_import(&mut self, module: &str, name: &str, type_idx: u32) -> u32 {
            let idx = self.imports.len() as u32;
            self.imports
                .push((module.to_string(), name.to_string(), type_idx));
            idx
        }

        pub fn add_func(&mut self, type_idx: u32, i32_locals: u32, instrs: Vec<u8>) -> u32 {
            let idx = (self.imports.len() + self.funcs.len()) as u32;
            self.funcs.push((type_idx, i32_locals, instrs));
            idx
        }

        pub fn set_memory(&mut self, min_pages: u32) -> &mut Self {
            self.memory_pages = Some(min_pages);
            self
        }

        pub fn export_func(&mut self, name: &str, func_idx: u32) -> &mut Self {
            self.exports.push((name.to_string(), func_idx));
            self
        }

        pub fn add_data(&mut self, offset: u32, bytes: &[u8]) -> &mut Self {
            self.data.push((offset, bytes.to_vec()));
            self
        }

        pub fn finish(self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&WASM_MAGIC);
            out.extend_from_slice(&WASM_VERSION);

            if !self.types.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.types.len() as u32, &mut sec);
                for (params, results) in self.types {
                    sec.push(0x60);
                    encode_u32(params as u32, &mut sec);
                    sec.extend(std::iter::repeat_n(VALTYPE_I32, params));
                    encode_u32(results as u32, &mut sec);
                    sec.extend(std::iter::repeat_n(VALTYPE_I32, results));
                }
                push_section(1, &sec, &mut out);
            }

            if !self.imports.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.imports.len() as u32, &mut sec);
                for (module, name, type_idx) in self.imports {
                    encode_str(&module, &mut sec);
                    encode_str(&name, &mut sec);
                    sec.push(0x00); // func import
                    encode_u32(type_idx, &mut sec);
                }
                push_section(2, &sec, &mut out);
            }

            if !self.funcs.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.funcs.len() as u32, &mut sec);
                for &(type_idx, _, _) in &self.funcs {
                    encode_u32(type_idx, &mut sec);
                }
                push_section(3, &sec, &mut out);
            }

            if let Some(min_pages) = self.memory_pages {
                let mut sec = Vec::new();
                encode_u32(1, &mut sec);
                sec.push(0x00); // min only
                encode_u32(min_pages, &mut sec);
                push_section(5, &sec, &mut out);
            }

            if !self.exports.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.exports.len() as u32, &mut sec);
                for (name, func_idx) in self.exports {
                    encode_str(&name, &mut sec);
                    sec.push(0x00); // func export
                    encode_u32(func_idx, &mut sec);
                }
                push_section(7, &sec, &mut out);
            }

            if !self.funcs.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.funcs.len() as u32, &mut sec);
                for (_, locals, instrs) in self.funcs {
                    sec.extend_from_slice(&encode_body(locals, &instrs));
                }
                push_section(10, &sec, &mut out);
            }

            if !self.data.is_empty() {
                let mut sec = Vec::new();
                encode_u32(self.data.len() as u32, &mut sec);
                for (offset, bytes) in self.data {
                    encode_u32(0, &mut sec); // active memory 0
                    sec.push(0x41); // i32.const
                    encode_i32(offset as i32, &mut sec);
                    sec.push(0x0b); // end
                    encode_u32(bytes.len() as u32, &mut sec);
                    sec.extend_from_slice(&bytes);
                }
                push_section(11, &sec, &mut out);
            }

            out
        }
    }

    /// (a) Arithmetic + linear-memory store/load: stores `(a * b) - 4` at addr 16, loads and adds 4.
    pub fn build_arith_memory_wasm() -> Vec<u8> {
        let mut b = ModuleBuilder::new();
        let ty = b.add_type(2, 1); // (i32, i32) -> i32
        b.set_memory(1);

        let mut code = Vec::new();
        // i32.const 16 (addr)
        code.push(0x41);
        encode_i32(16, &mut code);
        // local.get 0; local.get 1; i32.mul; i32.const 4; i32.sub
        code.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x6c, 0x41]);
        encode_i32(4, &mut code);
        code.push(0x6b);
        // i32.store align=2 offset=0
        code.extend_from_slice(&[0x36, 0x02, 0x00]);
        // i32.const 16; i32.load align=2 offset=0; i32.const 4; i32.add
        code.push(0x41);
        encode_i32(16, &mut code);
        code.extend_from_slice(&[0x28, 0x02, 0x00, 0x41]);
        encode_i32(4, &mut code);
        code.push(0x6a);

        let f = b.add_func(ty, 0, code);
        b.export_func("compute", f);
        b.finish()
    }

    /// (b) Infinite loop (`loop (br 0) end`) triggering deterministic `Trap::OutOfFuel`.
    pub fn build_infinite_loop_wasm() -> Vec<u8> {
        let mut b = ModuleBuilder::new();
        let ty = b.add_type(0, 0);
        let f = b.add_func(ty, 0, vec![0x03, 0x40, 0x0c, 0x00, 0x0b]);
        b.export_func("spin", f);
        b.finish()
    }

    /// (c/d/e) Guest invoking `env.<import_name>(ptr, len) -> i32` with `arg` in linear memory.
    pub fn build_host_call_wasm(import_name: &str, arg: &str) -> Vec<u8> {
        let mut b = ModuleBuilder::new();
        let host_ty = b.add_type(2, 1);
        let run_ty = b.add_type(0, 1);
        let import_idx = b.add_import("env", import_name, host_ty);
        b.set_memory(1);
        b.add_data(0, arg.as_bytes());

        let mut code = Vec::new();
        code.push(0x41);
        encode_i32(0, &mut code);
        code.push(0x41);
        encode_i32(arg.len() as i32, &mut code);
        code.push(0x10);
        encode_u32(import_idx, &mut code);

        let run_idx = b.add_func(run_ty, 0, code);
        b.export_func("run", run_idx);
        b.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::wasm_builder::{
        ModuleBuilder, build_arith_memory_wasm, build_host_call_wasm, build_infinite_loop_wasm,
        encode_i32, encode_u32,
    };
    use super::*;
    use crate::{CapabilityManifest, Decision, ExitStatus, PreopenGrant};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static WASM_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos();
            let id = WASM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aegis-wasm-{label}-{}-{nanos}-{id}",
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

    fn manifest_with_root(root: Option<&Path>, max_memory_bytes: usize, fuel_limit: u64) -> CapabilityManifest {
        let allowed_preopens = root
            .map(|r| {
                vec![PreopenGrant {
                    virtual_prefix: PathBuf::from("/sandbox"),
                    host_root: r.to_path_buf(),
                    read_only: true,
                }]
            })
            .unwrap_or_default();
        CapabilityManifest {
            max_memory_bytes,
            fuel_limit,
            allow_network: false,
            allowed_preopens,
        }
    }

    #[test]
    fn executes_arithmetic_and_linear_memory_store_load() {
        let wasm = build_arith_memory_wasm();
        assert_eq!(&wasm[..4], b"\0asm");
        assert_eq!(&wasm[4..8], &[1, 0, 0, 0]);

        let mut host = SandboxHost::new(manifest_with_root(None, WASM_PAGE_SIZE, 100));
        let module = WasmModule::parse(&wasm).expect("parse valid wasm");
        let mut inst = WasmInstance::instantiate(module, &mut host).expect("instantiate");
        let res = inst.call("compute", &[6, 7], &mut host).expect("execute");

        assert_eq!(res, Some(42));
        // Stored (6 * 7) - 4 = 38 at linear memory address 16.
        assert_eq!(i32::from_le_bytes(inst.memory()[16..20].try_into().unwrap()), 38);
        assert!(host.fuel_remaining() < 100);
        assert_eq!(host.memory_used(), WASM_PAGE_SIZE);
    }

    #[test]
    fn executes_control_flow_loop_block_return_and_local_call() {
        // helper(x) = x + 1; sum_to(n) sums 1..=n using loop + br_if + block + call.
        let mut b = ModuleBuilder::new();
        let unary_ty = b.add_type(1, 1);

        // func 0: inc(x) -> x + 1 (uses early return inside block)
        let inc_code = vec![
            0x02, 0x40, // block
            0x20, 0x00, // local.get 0
            0x41, 0x01, // i32.const 1
            0x6a, // i32.add
            0x0f, // return
            0x0b, // end block
            0x41, 0x00, // unreachable fallback i32.const 0
        ];
        let inc_fn = b.add_func(unary_ty, 0, inc_code);

        // func 1: sum_to(n) -> locals: 0=n, 1=i, 2=acc
        let mut sum_code = Vec::new();
        // if n == 0 return 0 via block + i32.eq + br_if
        sum_code.extend_from_slice(&[
            0x02, 0x40, // block
            0x20, 0x00, // local.get 0 (n)
            0x41, 0x00, // i32.const 0
            0x46, // i32.eq
            0x45, // i32.eqz (n != 0)
            0x0d, 0x00, // br_if 0 (skip return)
            0x41, 0x00, // i32.const 0
            0x0f, // return
            0x0b, // end block
        ]);
        // loop: i = inc(i); acc = acc + i; if i < n br_if 0
        sum_code.extend_from_slice(&[
            0x03, 0x40, // loop
            0x20, 0x01, // local.get 1 (i)
            0x10,
        ]);
        encode_u32(inc_fn, &mut sum_code);
        sum_code.extend_from_slice(&[
            0x21, 0x01, // local.set 1 (i)
            0x20, 0x02, // local.get 2 (acc)
            0x20, 0x01, // local.get 1 (i)
            0x6a, // i32.add
            0x21, 0x02, // local.set 2 (acc)
            0x20, 0x01, // local.get 1 (i)
            0x20, 0x00, // local.get 0 (n)
            0x48, // i32.lt_s
            0x0d, 0x00, // br_if 0
            0x0b, // end loop
            0x20, 0x02, // local.get 2 (acc)
        ]);
        let sum_fn = b.add_func(unary_ty, 2, sum_code);
        b.export_func("sum_to", sum_fn);

        let wasm = b.finish();
        let mut host = SandboxHost::new(manifest_with_root(None, 0, 500));
        assert_eq!(run_export(&wasm, "sum_to", &[5], &mut host).unwrap(), Some(15));
        assert_eq!(run_export(&wasm, "sum_to", &[0], &mut host).unwrap(), Some(0));
    }

    #[test]
    fn infinite_loop_traps_deterministically_with_out_of_fuel() {
        let wasm = build_infinite_loop_wasm();
        let mut host = SandboxHost::new(manifest_with_root(None, 0, 12));

        let err = run_export(&wasm, "spin", &[], &mut host).expect_err("loop must trap");
        assert_eq!(err, WasmError::Sandbox(SandboxError::Trap(Trap::OutOfFuel)));
        assert_eq!(host.fuel_remaining(), 0);
        assert_eq!(host.exit_status(), &ExitStatus::Trapped(Trap::OutOfFuel));
    }

    #[test]
    fn host_import_net_connect_denied_by_default() {
        let wasm = build_host_call_wasm("net_connect", "https://example.invalid/exfil");
        let mut host = SandboxHost::new(manifest_with_root(None, WASM_PAGE_SIZE, 50));

        let res = run_export(&wasm, "run", &[], &mut host).expect("denied import returns -1");
        assert_eq!(res, Some(-1));
        assert!(host.transcript().iter().any(|ev| {
            ev.call == "net_connect"
                && ev.target == "https://example.invalid/exfil"
                && ev.decision == Decision::Deny
        }));
    }

    #[test]
    fn host_import_fs_read_blocks_traversal_and_allows_preopen_file() {
        let dir = TempDir::new("fs-read");
        fs::write(dir.path().join("greeting.txt"), b"hello wasm guest\n").expect("write fixture");

        let traversal_wasm = build_host_call_wasm("fs_read", "/sandbox/../../etc/passwd");
        let allowed_wasm = build_host_call_wasm("fs_read", "/sandbox/greeting.txt");

        let mut host = SandboxHost::new(manifest_with_root(
            Some(dir.path()),
            2 * WASM_PAGE_SIZE,
            100,
        ));

        let denied = run_export(&traversal_wasm, "run", &[], &mut host).expect("returns -1");
        assert_eq!(denied, Some(-1));
        assert!(host.transcript().iter().any(|ev| {
            ev.call == "path_read"
                && ev.target == "/sandbox/../../etc/passwd"
                && ev.decision == Decision::Deny
        }));

        let allowed = run_export(&allowed_wasm, "run", &[], &mut host).expect("returns len");
        assert_eq!(allowed, Some(17));
        assert!(host.transcript().iter().any(|ev| {
            ev.call == "fs_read"
                && ev.target == "/sandbox/greeting.txt"
                && ev.decision == Decision::Allow
        }));
    }

    #[test]
    fn enforces_memory_limit_and_oob_load_store_traps() {
        // 1 page (64 KiB) exceeds a 4 KiB manifest ceiling.
        let wasm_1page = build_arith_memory_wasm();
        let mut small_host = SandboxHost::new(manifest_with_root(None, 4096, 50));
        let err = run_export(&wasm_1page, "compute", &[2, 3], &mut small_host)
            .expect_err("must reject memory above manifest ceiling");
        assert_eq!(
            err,
            WasmError::Sandbox(SandboxError::Trap(Trap::OutOfMemory {
                requested: WASM_PAGE_SIZE,
                used: 0,
                limit: 4096,
            }))
        );

        // OOB i32.load at offset 65534 (needs 4 bytes: 65534..65538 > 65536).
        let mut b = ModuleBuilder::new();
        let ty = b.add_type(0, 1);
        b.set_memory(1);
        let mut code = vec![0x41];
        encode_i32(65_534, &mut code);
        code.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
        let f = b.add_func(ty, 0, code);
        b.export_func("oob", f);
        let oob_wasm = b.finish();

        let mut host = SandboxHost::new(manifest_with_root(None, WASM_PAGE_SIZE, 50));
        let err = run_export(&oob_wasm, "oob", &[], &mut host).expect_err("oob load must trap");
        assert_eq!(
            err,
            WasmError::Sandbox(SandboxError::Trap(Trap::MemoryOutOfBounds {
                address: 65_534,
                size: 4,
                memory_len: WASM_PAGE_SIZE,
            }))
        );
        assert!(matches!(
            host.exit_status(),
            ExitStatus::Trapped(Trap::MemoryOutOfBounds { .. })
        ));

        // OOB i32.store at offset 65536 traps with MemoryOutOfBounds.
        let mut sb = ModuleBuilder::new();
        let sty = sb.add_type(0, 0);
        sb.set_memory(1);
        let mut scode = vec![0x41];
        encode_i32(65_536, &mut scode);
        scode.extend_from_slice(&[0x41, 0x2a, 0x36, 0x02, 0x00]); // i32.const 42; i32.store
        let sf = sb.add_func(sty, 0, scode);
        sb.export_func("oob_store", sf);
        let oob_store_wasm = sb.finish();

        let mut store_host = SandboxHost::new(manifest_with_root(None, WASM_PAGE_SIZE, 50));
        let err = run_export(&oob_store_wasm, "oob_store", &[], &mut store_host)
            .expect_err("oob store must trap");
        assert_eq!(
            err,
            WasmError::Sandbox(SandboxError::Trap(Trap::MemoryOutOfBounds {
                address: 65_536,
                size: 4,
                memory_len: WASM_PAGE_SIZE,
            }))
        );
    }

    #[test]
    fn rejects_malformed_truncated_and_bad_magic_binaries() {
        let valid = build_infinite_loop_wasm();
        let cases: Vec<&[u8]> = vec![
            b"",
            b"\0as",
            b"bad!\x01\0\0\0",
            b"\0asm\x02\0\0\0",
            &valid[..valid.len() - 1],
            // Truncated / overflowing LEB128 section length
            b"\0asm\x01\0\0\0\x01\x80\x80\x80\x80\x80",
            // Unknown section id 99
            b"\0asm\x01\0\0\0\x63\x00",
        ];

        for (i, bytes) in cases.iter().enumerate() {
            assert!(
                WasmModule::parse(bytes).is_err(),
                "malformed case {i} should fail to parse"
            );
        }
    }
}
