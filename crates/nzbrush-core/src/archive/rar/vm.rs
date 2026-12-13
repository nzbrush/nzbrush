//! Pure-Rust RAR 2.9 / 3.x / 4.x (`UnpVer == 29`) Virtual Machine & Standard Filter engine.
//!
//! Implements all 7 RAR 2.9 standard filters (`E8`, `E8E9`, `Itanium`, `Delta`, `RGB`, `Audio`,
//! `Upcase`) as well as the full bounded safe RarVM bytecode disassembler and interpreter with
//! strict memory wrapping (`& VM_MEMMASK`) and step-count limits.

use crate::error::{NzbError, Result};
use std::io::Write;

pub(crate) const VM_MEMSIZE: usize = 0x40000; // 256 KiB
pub(crate) const VM_MEMMASK: usize = VM_MEMSIZE - 1;
pub(crate) const VM_GLOBALMEMADDR: usize = 0x3C000;
pub(crate) const VM_GLOBALMEMSIZE: usize = 0x2000;
pub(crate) const VM_FIXEDGLOBALSIZE: usize = 64;

const MAX_VM_OPS: usize = 25_000_000;
const MAX_FILTERS: usize = 1024;
const MAX_PRG_STACK: usize = 8192;
const MAX_VM_CODE_SIZE: usize = 0x10000;

const VM_FC: u32 = 1;
const VM_FZ: u32 = 2;
const VM_FS: u32 = 0x8000_0000;

// Command flag bits (matching RAR 2.9 VM specification)
const VMCF_OP0: u8 = 0;
const VMCF_OP1: u8 = 1;
const VMCF_OP2: u8 = 2;
const VMCF_OPMASK: u8 = 3;
const VMCF_BYTEMODE: u8 = 4;
const VMCF_JUMP: u8 = 8;
const VMCF_PROC: u8 = 16;
const VMCF_USEFLAGS: u8 = 32;
const VMCF_CHFLAGS: u8 = 64;

#[rustfmt::skip]
const VM_CMD_FLAGS: [u8; 40] = [
    /* 00 MOV   */ VMCF_OP2 | VMCF_BYTEMODE,
    /* 01 CMP   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 02 ADD   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 03 SUB   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 04 JZ    */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 05 JNZ   */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 06 INC   */ VMCF_OP1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 07 DEC   */ VMCF_OP1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 08 JMP   */ VMCF_OP1 | VMCF_JUMP,
    /* 09 XOR   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 10 AND   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 11 OR    */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 12 TEST  */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 13 JS    */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 14 JNS   */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 15 JB    */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 16 JBE   */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 17 JA    */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 18 JAE   */ VMCF_OP1 | VMCF_JUMP | VMCF_USEFLAGS,
    /* 19 PUSH  */ VMCF_OP1,
    /* 20 POP   */ VMCF_OP1,
    /* 21 CALL  */ VMCF_OP1 | VMCF_PROC,
    /* 22 RET   */ VMCF_OP0 | VMCF_PROC,
    /* 23 NOT   */ VMCF_OP1 | VMCF_BYTEMODE,
    /* 24 SHL   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 25 SHR   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 26 SAR   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 27 NEG   */ VMCF_OP1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    /* 28 PUSHA */ VMCF_OP0,
    /* 29 POPA  */ VMCF_OP0,
    /* 30 PUSHF */ VMCF_OP0 | VMCF_USEFLAGS,
    /* 31 POPF  */ VMCF_OP0 | VMCF_CHFLAGS,
    /* 32 MOVZX */ VMCF_OP2,
    /* 33 MOVSX */ VMCF_OP2,
    /* 34 XCHG  */ VMCF_OP2 | VMCF_BYTEMODE,
    /* 35 MUL   */ VMCF_OP2 | VMCF_BYTEMODE,
    /* 36 DIV   */ VMCF_OP2 | VMCF_BYTEMODE,
    /* 37 ADC   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_USEFLAGS | VMCF_CHFLAGS,
    /* 38 SBB   */ VMCF_OP2 | VMCF_BYTEMODE | VMCF_USEFLAGS | VMCF_CHFLAGS,
    /* 39 PRINT */ VMCF_OP0,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StandardFilter {
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
    Upcase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmOp {
    None,
    Reg(u8),
    Int(u32),
    RegMem { reg: Option<u8>, base: u32 },
}

#[derive(Debug, Clone, Copy)]
struct VmPreparedCommand {
    opcode: u8,
    byte_mode: bool,
    op1: VmOp,
    op2: VmOp,
}

#[derive(Debug, Clone)]
enum VmProgramCode {
    Standard(StandardFilter),
    Bytecode(Vec<VmPreparedCommand>),
}

#[derive(Debug, Clone)]
struct FilterTemplate {
    code: VmProgramCode,
    static_data: Vec<u8>,
    global_data: Vec<u8>,
    exec_count: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct StackFilter {
    pub(crate) block_start: usize,
    pub(crate) block_length: usize,
    pub(crate) next_window: bool,
    pub(crate) parent_filter: usize,
    pub(crate) init_r: [u32; 7],
    pub(crate) global_data: Vec<u8>,
}

/// MSB-first bit reader over a filter code byte slice (matching RAR 2.9 `BitInput`).
pub(crate) struct VmBitInput<'a> {
    data: &'a [u8],
    in_addr: usize,
    in_bit: usize,
}

impl<'a> VmBitInput<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            in_addr: 0,
            in_bit: 0,
        }
    }

    #[inline]
    pub(crate) fn get_bits(&self) -> u32 {
        let b0 = *self.data.get(self.in_addr).unwrap_or(&0) as u32;
        let b1 = *self.data.get(self.in_addr + 1).unwrap_or(&0) as u32;
        let b2 = *self.data.get(self.in_addr + 2).unwrap_or(&0) as u32;
        let bit_field = (b0 << 16) | (b1 << 8) | b2;
        (bit_field >> (8 - self.in_bit)) & 0xFFFF
    }

    #[inline]
    pub(crate) fn add_bits(&mut self, bits: usize) {
        let total = self.in_bit + bits;
        self.in_addr += total >> 3;
        self.in_bit = total & 7;
    }

    /// RAR 2.9 `RarVM::ReadData` variable-length integer decoding.
    pub(crate) fn read_data(&mut self) -> u32 {
        let data = self.get_bits();
        match data & 0xC000 {
            0x0000 => {
                self.add_bits(6);
                (data >> 10) & 0xF
            }
            0x4000 => {
                if (data & 0x3C00) == 0 {
                    let val = 0xFFFF_FF00 | ((data >> 2) & 0xFF);
                    self.add_bits(14);
                    val
                } else {
                    let val = (data >> 6) & 0xFF;
                    self.add_bits(10);
                    val
                }
            }
            0x8000 => {
                self.add_bits(2);
                let val = self.get_bits();
                self.add_bits(16);
                val
            }
            _ => {
                self.add_bits(2);
                let hi = self.get_bits();
                self.add_bits(16);
                let lo = self.get_bits();
                self.add_bits(16);
                (hi << 16) | lo
            }
        }
    }

    fn decode_arg(&mut self, byte_mode: bool) -> VmOp {
        let data = self.get_bits();
        if (data & 0x8000) != 0 {
            let reg = ((data >> 12) & 7) as u8;
            self.add_bits(4);
            VmOp::Reg(reg)
        } else if (data & 0xC000) == 0 {
            if byte_mode {
                let val = (data >> 6) & 0xFF;
                self.add_bits(10);
                VmOp::Int(val)
            } else {
                self.add_bits(2);
                VmOp::Int(self.read_data())
            }
        } else if (data & 0x2000) == 0 {
            let reg = ((data >> 10) & 7) as u8;
            self.add_bits(6);
            VmOp::RegMem {
                reg: Some(reg),
                base: 0,
            }
        } else {
            let reg = if (data & 0x1000) == 0 {
                let r = ((data >> 9) & 7) as u8;
                self.add_bits(7);
                Some(r)
            } else {
                self.add_bits(4);
                None
            };
            let base = self.read_data();
            VmOp::RegMem { reg, base }
        }
    }
}

pub(crate) fn is_standard_filter(code: &[u8]) -> Option<StandardFilter> {
    const TABLE: &[(usize, u32, StandardFilter)] = &[
        (53, 0xad57_6887, StandardFilter::E8),
        (57, 0x3cd7_e57e, StandardFilter::E8E9),
        (120, 0x3769_893f, StandardFilter::Itanium),
        (29, 0x0e06_077d, StandardFilter::Delta),
        (149, 0x1c2c_5dc8, StandardFilter::Rgb),
        (216, 0xbc85_e701, StandardFilter::Audio),
        (40, 0x46b9_c560, StandardFilter::Upcase),
    ];
    let crc = crc32fast::hash(code);
    for &(len, expected_crc, kind) in TABLE {
        if code.len() == len && crc == expected_crc {
            return Some(kind);
        }
    }
    None
}

fn prepare_program(code: &[u8]) -> Result<(VmProgramCode, Vec<u8>)> {
    if code.is_empty() {
        return Err(NzbError::Archive("Empty RAR4 VM bytecode".into()));
    }
    let mut xor_sum = 0u8;
    for &b in &code[1..] {
        xor_sum ^= b;
    }
    if xor_sum != code[0] {
        return Err(NzbError::Archive(
            "RAR4 VM bytecode XOR checksum mismatch".into(),
        ));
    }

    if let Some(std_filter) = is_standard_filter(code) {
        return Ok((VmProgramCode::Standard(std_filter), Vec::new()));
    }

    let body = &code[1..];
    let mut inp = VmBitInput::new(body);
    let mut static_data = Vec::new();
    if (inp.get_bits() & 0x8000) != 0 {
        inp.add_bits(1);
        let data_size = inp.read_data() as usize + 1;
        if data_size > VM_GLOBALMEMSIZE {
            return Err(NzbError::Archive(
                "RAR4 VM static data size exceeds global memory".into(),
            ));
        }
        static_data.reserve(data_size);
        for _ in 0..data_size {
            if inp.in_addr >= body.len() {
                break;
            }
            static_data.push((inp.get_bits() >> 8) as u8);
            inp.add_bits(8);
        }
    } else {
        inp.add_bits(1);
    }

    let mut cmds = Vec::new();
    let total_bits = body.len() * 8;
    while inp.in_addr < body.len() {
        let cur_bit = inp.in_addr * 8 + inp.in_bit;
        let rem_bits = total_bits.saturating_sub(cur_bit);
        let data = inp.get_bits();
        if rem_bits < 6 || (rem_bits < 8 && (data & 0x8000) == 0) {
            break;
        }
        let opcode = if (data & 0x8000) == 0 {
            inp.add_bits(4);
            (data >> 12) as u8
        } else {
            inp.add_bits(6);
            ((data >> 10) - 24) as u8
        };
        if opcode as usize >= VM_CMD_FLAGS.len() {
            return Err(NzbError::Archive(format!(
                "Invalid RAR4 VM opcode {opcode}"
            )));
        }
        let flags = VM_CMD_FLAGS[opcode as usize];
        let byte_mode = if (flags & VMCF_BYTEMODE) != 0 {
            let bm = (inp.get_bits() >> 15) != 0;
            inp.add_bits(1);
            bm
        } else {
            false
        };
        let op_num = flags & VMCF_OPMASK;
        let mut op1 = VmOp::None;
        let mut op2 = VmOp::None;
        if op_num > 0 {
            op1 = inp.decode_arg(byte_mode);
            if op_num == 2 {
                op2 = inp.decode_arg(byte_mode);
            } else if let VmOp::Int(raw_dist) = op1 {
                if (flags & (VMCF_JUMP | VMCF_PROC)) != 0 {
                    let cur_pos = cmds.len() as i64;
                    let mut dist = raw_dist as i64;
                    if dist >= 256 {
                        dist -= 256;
                    } else {
                        if dist >= 136 {
                            dist -= 264;
                        } else if dist >= 16 {
                            dist -= 8;
                        } else if dist >= 8 {
                            dist -= 16;
                        }
                        dist += cur_pos;
                    }
                    op1 = VmOp::Int(dist as u32);
                }
            }
        }
        cmds.push(VmPreparedCommand {
            opcode,
            byte_mode,
            op1,
            op2,
        });
    }
    // Sentinel RET so falling off the end returns cleanly.
    cmds.push(VmPreparedCommand {
        opcode: 22, // RET
        byte_mode: false,
        op1: VmOp::None,
        op2: VmOp::None,
    });
    Ok((VmProgramCode::Bytecode(cmds), static_data))
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    let b0 = buf[off & VM_MEMMASK];
    let b1 = buf[(off + 1) & VM_MEMMASK];
    let b2 = buf[(off + 2) & VM_MEMMASK];
    let b3 = buf[(off + 3) & VM_MEMMASK];
    u32::from_le_bytes([b0, b1, b2, b3])
}

#[inline]
fn write_le_u32(buf: &mut [u8], off: usize, val: u32) {
    let bytes = val.to_le_bytes();
    buf[off & VM_MEMMASK] = bytes[0];
    buf[(off + 1) & VM_MEMMASK] = bytes[1];
    buf[(off + 2) & VM_MEMMASK] = bytes[2];
    buf[(off + 3) & VM_MEMMASK] = bytes[3];
}

#[inline]
fn set_le_u32_slice(slice: &mut [u8], off: usize, val: u32) {
    slice[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn itanium_get_bits(data: &[u8], bit_pos: usize, bit_count: u32) -> u32 {
    let in_addr = bit_pos / 8;
    let in_bit = (bit_pos & 7) as u32;
    let mut bit_field = (data[in_addr] as u32)
        | ((data[in_addr + 1] as u32) << 8)
        | ((data[in_addr + 2] as u32) << 16)
        | ((data[in_addr + 3] as u32) << 24);
    bit_field >>= in_bit;
    bit_field & (0xFFFF_FFFFu32 >> (32 - bit_count))
}

#[inline]
fn itanium_set_bits(data: &mut [u8], new_value: u32, bit_pos: usize, bit_count: u32) {
    let in_addr = bit_pos / 8;
    let in_bit = (bit_pos & 7) as u32;
    let mask = !((0xFFFF_FFFFu32 >> (32 - bit_count)) << in_bit);
    let mut word = u32::from_le_bytes([
        data[in_addr],
        data[in_addr + 1],
        data[in_addr + 2],
        data[in_addr + 3],
    ]);
    word = (word & mask) | (new_value << in_bit);
    let bytes = word.to_le_bytes();
    data[in_addr..in_addr + 4].copy_from_slice(&bytes);
}

/// Stateful RAR 2.9 / 3.x / 4.x VM & filter manager owned by `Rar29Decoder`.
pub(crate) struct RarVmEngine {
    /// 256 KiB VM memory (allocated lazily only when a VM filter is encountered).
    pub(crate) mem: Vec<u8>,
    filters: Vec<FilterTemplate>,
    old_filter_lengths: Vec<usize>,
    prg_stack: Vec<Option<StackFilter>>,
    last_filter: usize,
}

impl Default for RarVmEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RarVmEngine {
    pub(crate) fn new() -> Self {
        Self {
            mem: Vec::new(),
            filters: Vec::new(),
            old_filter_lengths: Vec::new(),
            prg_stack: Vec::new(),
            last_filter: 0,
        }
    }

    pub(crate) fn ensure_mem(&mut self) {
        if self.mem.is_empty() {
            self.mem.resize(VM_MEMSIZE, 0);
        }
    }

    pub(crate) fn init_filters(&mut self) {
        self.filters.clear();
        self.old_filter_lengths.clear();
        self.prg_stack.clear();
        self.last_filter = 0;
    }

    pub(crate) fn reset_prg_stack(&mut self) {
        self.prg_stack.clear();
    }

    #[inline]
    pub(crate) fn has_pending_filters(&self) -> bool {
        !self.prg_stack.is_empty()
    }

    #[inline]
    pub(crate) fn has_any_next_window_filter(&self) -> bool {
        self.prg_stack.iter().flatten().any(|flt| flt.next_window)
    }

    /// Returns how many more bytes must enter the sliding window before the next active
    /// (non-`next_window`) pending VM filter block is completely decoded and ready to execute.
    /// Returns `Some(0)` if it is already ready, or `None` if no active pending filter exists.
    pub(crate) fn bytes_until_first_pending_filter_end(
        &self,
        wr_ptr: usize,
        write_size: usize,
        win_mask: usize,
    ) -> Option<usize> {
        for slot in &self.prg_stack {
            let Some(flt) = slot.as_ref() else {
                continue;
            };
            if flt.next_window {
                continue;
            }
            let block_start = flt.block_start & win_mask;
            let dist = block_start.wrapping_sub(wr_ptr) & win_mask;
            let needed = dist.saturating_add(flt.block_length);
            return Some(needed.saturating_sub(write_size));
        }
        None
    }

    /// Flush decoded bytes from a circular sliding window through any scheduled VM filters.
    /// Returns the remaining unflushed `pending` byte count in the window.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn flush_window_with_filters<W: Write>(
        &mut self,
        win_buf: &[u8],
        win_size: usize,
        win_mask: usize,
        write_pos: usize,
        pending: usize,
        written_file_size: &mut u64,
        out: &mut W,
        final_flush: bool,
    ) -> Result<usize> {
        let mut wr_ptr = (write_pos + win_size - pending) & win_mask;
        let mut write_size = pending;

        if write_size == 0 {
            if final_flush {
                self.reset_prg_stack();
            }
            return Ok(0);
        }

        let stack_len = self.prg_stack.len();
        let mut i = 0usize;
        while i < stack_len {
            let Some(flt_ref) = self.prg_stack[i].as_mut() else {
                i += 1;
                continue;
            };
            if flt_ref.next_window {
                flt_ref.next_window = false;
                i += 1;
                continue;
            }
            let block_start = flt_ref.block_start & win_mask;
            let block_length = flt_ref.block_length;
            let dist_to_block = block_start.wrapping_sub(wr_ptr) & win_mask;
            if dist_to_block < write_size {
                if dist_to_block > 0 {
                    write_circular_area(win_buf, win_size, wr_ptr, dist_to_block, out)?;
                    *written_file_size += dist_to_block as u64;
                    wr_ptr = block_start;
                    write_size -= dist_to_block;
                }
                if block_length <= write_size {
                    let mut flt = self.prg_stack[i].take().unwrap();
                    self.set_memory_from_circular(win_buf, block_start, block_length, win_size);
                    let (mut filt_off, mut filt_len) =
                        self.execute_stack_filter(&mut flt, *written_file_size)?;

                    // Execute any chained filters targeting the exact same block_start and output size.
                    while i + 1 < stack_len {
                        let should_chain = matches!(
                            &self.prg_stack[i + 1],
                            Some(next)
                                if (next.block_start & win_mask) == block_start
                                    && next.block_length == filt_len
                                    && !next.next_window
                        );
                        if !should_chain {
                            break;
                        }
                        i += 1;
                        let mut next_flt = self.prg_stack[i].take().unwrap();
                        self.copy_within_mem(filt_off, 0, filt_len);
                        let (off, len) =
                            self.execute_stack_filter(&mut next_flt, *written_file_size)?;
                        filt_off = off;
                        filt_len = len;
                    }

                    if filt_len > 0 {
                        out.write_all(&self.mem[filt_off..filt_off + filt_len])?;
                        *written_file_size += filt_len as u64;
                    }
                    wr_ptr = (block_start + block_length) & win_mask;
                    write_size -= block_length;
                } else if final_flush {
                    // End of file reached before the declared filter block completed; flush remaining
                    // decoded bytes unfiltered and let the caller's length/CRC check validate.
                    break;
                } else {
                    if block_length > win_size - 512 {
                        return Err(NzbError::Archive(
                            "RAR4 VM filter block length exceeds sliding window capacity".into(),
                        ));
                    }
                    for slot in &mut self.prg_stack[i..stack_len] {
                        if let Some(f) = slot.as_mut() {
                            f.next_window = false;
                        }
                    }
                    self.prg_stack.retain(|slot| slot.is_some());
                    return Ok(write_size);
                }
            }
            i += 1;
        }

        if write_size > 0 {
            write_circular_area(win_buf, win_size, wr_ptr, write_size, out)?;
            *written_file_size += write_size as u64;
        }
        if final_flush {
            self.reset_prg_stack();
        } else {
            self.prg_stack.retain(|slot| slot.is_some());
        }
        Ok(0)
    }

    /// Parse a RAR 2.9 filter descriptor block (`AddVMCode`) and push it onto `prg_stack`.
    pub(crate) fn add_vm_code(
        &mut self,
        first_byte: u8,
        code: &[u8],
        unp_ptr: usize,
        pending: usize,
        win_size: usize,
        win_mask: usize,
    ) -> Result<()> {
        self.ensure_mem();
        let mut inp = VmBitInput::new(code);

        let filt_pos = if (first_byte & 0x80) != 0 {
            let p = inp.read_data() as usize;
            if p == 0 {
                self.init_filters();
                0
            } else {
                p - 1
            }
        } else {
            self.last_filter
        };

        if filt_pos > self.filters.len() || filt_pos > self.old_filter_lengths.len() {
            return Err(NzbError::Archive(format!(
                "Invalid RAR4 VM filter index {filt_pos} (have {})",
                self.filters.len()
            )));
        }
        let new_filter = filt_pos == self.filters.len();
        let (parent_filter, exec_count) = if new_filter {
            if filt_pos >= MAX_FILTERS {
                return Err(NzbError::Archive(
                    "RAR4 VM filter table limit exceeded".into(),
                ));
            }
            (filt_pos, 0u32)
        } else {
            (filt_pos, self.filters[filt_pos].exec_count.wrapping_add(1))
        };

        if self.prg_stack.len() >= MAX_PRG_STACK {
            return Err(NzbError::Archive(
                "RAR4 VM pending filter stack limit exceeded".into(),
            ));
        }

        let mut rel_block_start = inp.read_data() as usize;
        if (first_byte & 0x40) != 0 {
            rel_block_start = rel_block_start.wrapping_add(258);
        }
        let block_start = rel_block_start.wrapping_add(unp_ptr) & win_mask;

        let block_length = if (first_byte & 0x20) != 0 {
            inp.read_data() as usize
        } else {
            self.old_filter_lengths.get(filt_pos).copied().unwrap_or(0)
        };
        let next_window = pending != 0 && (win_size - pending) <= rel_block_start;

        let mut init_r = [0u32; 7];
        init_r[3] = VM_GLOBALMEMADDR as u32;
        init_r[4] = block_length as u32;
        init_r[5] = exec_count;

        if (first_byte & 0x10) != 0 {
            let init_mask = inp.get_bits() >> 9;
            inp.add_bits(7);
            for (i, r) in init_r.iter_mut().enumerate() {
                if (init_mask & (1 << i)) != 0 {
                    *r = inp.read_data();
                }
            }
        }

        let prepared_new = if new_filter {
            let vm_code_size = inp.read_data() as usize;
            if vm_code_size == 0 || vm_code_size >= MAX_VM_CODE_SIZE {
                return Err(NzbError::Archive(format!(
                    "Invalid RAR4 VM code size {vm_code_size}"
                )));
            }
            let mut vm_code = vec![0u8; vm_code_size];
            for b in &mut vm_code {
                if inp.in_addr >= code.len() {
                    return Err(NzbError::Archive("Truncated RAR4 VM bytecode block".into()));
                }
                *b = (inp.get_bits() >> 8) as u8;
                inp.add_bits(8);
            }
            Some(prepare_program(&vm_code)?)
        } else {
            None
        };

        let mut global_data = vec![0u8; VM_FIXEDGLOBALSIZE];
        for (i, &val) in init_r.iter().enumerate() {
            set_le_u32_slice(&mut global_data, i * 4, val);
        }
        set_le_u32_slice(&mut global_data, 0x1C, block_length as u32);
        set_le_u32_slice(&mut global_data, 0x20, 0);
        set_le_u32_slice(&mut global_data, 0x2C, exec_count);

        if (first_byte & 0x08) != 0 {
            if inp.in_addr >= code.len() {
                return Err(NzbError::Archive("Truncated RAR4 VM global data".into()));
            }
            let data_size = inp.read_data() as usize;
            if data_size > VM_GLOBALMEMSIZE - VM_FIXEDGLOBALSIZE {
                return Err(NzbError::Archive(
                    "RAR4 VM global data size exceeds limit".into(),
                ));
            }
            global_data.resize(VM_FIXEDGLOBALSIZE + data_size, 0);
            for slot in &mut global_data[VM_FIXEDGLOBALSIZE..] {
                if inp.in_addr >= code.len() {
                    return Err(NzbError::Archive(
                        "Truncated RAR4 VM global data bytes".into(),
                    ));
                }
                *slot = (inp.get_bits() >> 8) as u8;
                inp.add_bits(8);
            }
        }

        // Commit state mutations only after all descriptor parsing succeeds.
        self.last_filter = filt_pos;
        if let Some((program, static_data)) = prepared_new {
            self.filters.push(FilterTemplate {
                code: program,
                static_data,
                global_data: Vec::new(),
                exec_count: 0,
            });
            self.old_filter_lengths.push(block_length);
        } else {
            self.filters[filt_pos].exec_count = exec_count;
            self.old_filter_lengths[filt_pos] = block_length;
        }
        self.prg_stack.push(Some(StackFilter {
            block_start,
            block_length,
            next_window,
            parent_filter,
            init_r,
            global_data,
        }));
        Ok(())
    }

    pub(crate) fn set_memory_from_circular(
        &mut self,
        win_buf: &[u8],
        start: usize,
        len: usize,
        win_size: usize,
    ) {
        self.ensure_mem();
        let copy_len = len.min(VM_MEMSIZE);
        if copy_len == 0 {
            return;
        }
        if start + copy_len <= win_size {
            self.mem[..copy_len].copy_from_slice(&win_buf[start..start + copy_len]);
        } else {
            let first = win_size - start;
            self.mem[..first].copy_from_slice(&win_buf[start..win_size]);
            self.mem[first..copy_len].copy_from_slice(&win_buf[..copy_len - first]);
        }
    }

    pub(crate) fn copy_within_mem(&mut self, src: usize, dst: usize, len: usize) {
        let copy_len = len.min(VM_MEMSIZE.saturating_sub(dst));
        if copy_len == 0 || src == dst || src.saturating_add(copy_len) > VM_MEMSIZE {
            return;
        }
        self.mem.copy_within(src..src + copy_len, dst);
    }

    /// Execute a `StackFilter` against the data already loaded in `self.mem[0..block_length]`.
    /// Returns `(filtered_data_offset, filtered_data_size)` inside `self.mem`.
    pub(crate) fn execute_stack_filter(
        &mut self,
        flt: &mut StackFilter,
        written_file_size: u64,
    ) -> Result<(usize, usize)> {
        self.ensure_mem();
        let parent_idx = flt.parent_filter;
        if parent_idx >= self.filters.len() {
            return Err(NzbError::Archive("RAR4 VM invalid parent filter".into()));
        }

        // Propagate saved global data from prior executions of the same parent filter.
        if self.filters[parent_idx].global_data.len() > VM_FIXEDGLOBALSIZE {
            let parent_len = self.filters[parent_idx].global_data.len();
            if flt.global_data.len() < parent_len {
                flt.global_data.resize(parent_len, 0);
            }
            flt.global_data[VM_FIXEDGLOBALSIZE..parent_len]
                .copy_from_slice(&self.filters[parent_idx].global_data[VM_FIXEDGLOBALSIZE..]);
        }

        if flt.global_data.len() < VM_FIXEDGLOBALSIZE {
            flt.global_data.resize(VM_FIXEDGLOBALSIZE, 0);
        }
        flt.init_r[6] = written_file_size as u32;
        set_le_u32_slice(&mut flt.global_data, 0x24, written_file_size as u32);
        set_le_u32_slice(&mut flt.global_data, 0x28, (written_file_size >> 32) as u32);

        // Load global data + static data into VM global memory region.
        let global_size = flt.global_data.len().min(VM_GLOBALMEMSIZE);
        self.mem[VM_GLOBALMEMADDR..VM_GLOBALMEMADDR + global_size]
            .copy_from_slice(&flt.global_data[..global_size]);
        let static_size = self.filters[parent_idx]
            .static_data
            .len()
            .min(VM_GLOBALMEMSIZE - global_size);
        if static_size > 0 {
            self.mem[VM_GLOBALMEMADDR + global_size..VM_GLOBALMEMADDR + global_size + static_size]
                .copy_from_slice(&self.filters[parent_idx].static_data[..static_size]);
        }

        let mut regs = [0u32; 8];
        regs[..7].copy_from_slice(&flt.init_r);
        regs[7] = VM_MEMSIZE as u32;

        match &self.filters[parent_idx].code {
            VmProgramCode::Standard(kind) => {
                execute_standard_filter(*kind, &mut self.mem, &regs);
            }
            VmProgramCode::Bytecode(cmds) => {
                // Clone program ref via split borrow: copy commands only if non-standard (rare).
                let cmds_cloned = cmds.clone();
                execute_bytecode(&cmds_cloned, &mut self.mem, &mut regs)?;
            }
        }

        let mut new_block_pos =
            read_le_u32(&self.mem, VM_GLOBALMEMADDR + 0x20) as usize & VM_MEMMASK;
        let mut new_block_size =
            read_le_u32(&self.mem, VM_GLOBALMEMADDR + 0x1C) as usize & VM_MEMMASK;
        if new_block_pos + new_block_size >= VM_MEMSIZE {
            new_block_pos = 0;
            new_block_size = 0;
        }

        // Persist global data back to parent filter if the VM requested it via [0x30].
        let saved_data_size = (read_le_u32(&self.mem, VM_GLOBALMEMADDR + 0x30) as usize)
            .min(VM_GLOBALMEMSIZE - VM_FIXEDGLOBALSIZE);
        if saved_data_size != 0 {
            let total = VM_FIXEDGLOBALSIZE + saved_data_size;
            self.filters[parent_idx].global_data.resize(total, 0);
            self.filters[parent_idx].global_data[..total]
                .copy_from_slice(&self.mem[VM_GLOBALMEMADDR..VM_GLOBALMEMADDR + total]);
        } else {
            self.filters[parent_idx].global_data.clear();
        }

        Ok((new_block_pos, new_block_size))
    }

    #[cfg(test)]
    pub(crate) fn execute_queued_filter_for_test(
        &mut self,
        stack_idx: usize,
        written_file_size: u64,
    ) -> Result<(usize, usize)> {
        let mut flt = self.prg_stack[stack_idx]
            .take()
            .expect("queued stack filter must exist at index");
        self.execute_stack_filter(&mut flt, written_file_size)
    }
}

#[inline]
fn write_circular_area<W: Write>(
    win_buf: &[u8],
    win_size: usize,
    start: usize,
    len: usize,
    out: &mut W,
) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    if start + len <= win_size {
        out.write_all(&win_buf[start..start + len])?;
    } else {
        let first = win_size - start;
        out.write_all(&win_buf[start..win_size])?;
        out.write_all(&win_buf[..len - first])?;
    }
    Ok(())
}

pub(crate) fn execute_standard_filter(kind: StandardFilter, mem: &mut [u8], regs: &[u32; 8]) {
    match kind {
        StandardFilter::E8 | StandardFilter::E8E9 => {
            let data_size = regs[4] as usize;
            let file_offset = regs[6];
            if !(5..VM_GLOBALMEMADDR).contains(&data_size) {
                return;
            }
            const FILE_SIZE: i32 = 0x100_0000;
            let cmp_e9 = kind == StandardFilter::E8E9;
            let mut cur_pos = 0usize;
            while cur_pos + 4 < data_size {
                let b = mem[cur_pos];
                cur_pos += 1;
                if b == 0xE8 || (cmp_e9 && b == 0xE9) {
                    let offset = (cur_pos as u32).wrapping_add(file_offset) as i32;
                    let addr = i32::from_le_bytes(mem[cur_pos..cur_pos + 4].try_into().unwrap());
                    let new_addr = if addr < 0 {
                        if addr.wrapping_add(offset) >= 0 {
                            addr.wrapping_add(FILE_SIZE)
                        } else {
                            addr
                        }
                    } else if addr < FILE_SIZE {
                        addr.wrapping_sub(offset)
                    } else {
                        addr
                    };
                    mem[cur_pos..cur_pos + 4].copy_from_slice(&new_addr.to_le_bytes());
                    cur_pos += 4;
                }
            }
        }
        StandardFilter::Itanium => {
            let data_size = regs[4] as usize;
            let mut file_offset = regs[6] >> 4;
            if !(22..VM_GLOBALMEMADDR).contains(&data_size) {
                return;
            }
            const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
            let mut cur_pos = 0usize;
            while cur_pos + 21 < data_size {
                let byte = (mem[cur_pos] & 0x1F) as i32 - 0x10;
                if byte >= 0 {
                    let cmd_mask = MASKS[byte as usize];
                    if cmd_mask != 0 {
                        for i in 0..=2usize {
                            if (cmd_mask & (1 << i)) != 0 {
                                let start_pos = i * 41 + 5;
                                let op_type = itanium_get_bits(&mem[cur_pos..], start_pos + 37, 4);
                                if op_type == 5 {
                                    let offset =
                                        itanium_get_bits(&mem[cur_pos..], start_pos + 13, 20);
                                    let new_val = offset.wrapping_sub(file_offset) & 0xF_FFFF;
                                    itanium_set_bits(
                                        &mut mem[cur_pos..],
                                        new_val,
                                        start_pos + 13,
                                        20,
                                    );
                                }
                            }
                        }
                    }
                }
                cur_pos += 16;
                file_offset = file_offset.wrapping_add(1);
            }
        }
        StandardFilter::Delta => {
            let data_size = regs[4] as usize;
            let channels = regs[0] as usize;
            write_le_u32(mem, VM_GLOBALMEMADDR + 0x20, data_size as u32);
            if data_size >= VM_GLOBALMEMADDR / 2 || channels == 0 {
                return;
            }
            let border = data_size * 2;
            let mut src_pos = 0usize;
            for cur_channel in 0..channels {
                let mut prev_byte = 0u8;
                let mut dest_pos = data_size + cur_channel;
                while dest_pos < border {
                    prev_byte = prev_byte.wrapping_sub(mem[src_pos]);
                    src_pos += 1;
                    mem[dest_pos] = prev_byte;
                    dest_pos += channels;
                }
            }
        }
        StandardFilter::Rgb => {
            let data_size = regs[4] as usize;
            let width = regs[0].wrapping_sub(3) as i32;
            let pos_r = regs[1] as usize;
            write_le_u32(mem, VM_GLOBALMEMADDR + 0x20, data_size as u32);
            if !(3..VM_GLOBALMEMADDR / 2).contains(&data_size) || pos_r > 2 {
                return;
            }
            const CHANNELS: usize = 3;
            let mut src_pos = 0usize;
            for cur_channel in 0..CHANNELS {
                let mut prev_byte = 0u32;
                let mut i = cur_channel;
                while i < data_size {
                    let upper_pos = i as i32 - width;
                    let predicted = if upper_pos >= 3 && (upper_pos as usize) < data_size {
                        let up_idx = data_size + upper_pos as usize;
                        let upper_byte = mem[up_idx] as u32;
                        let upper_left_byte = mem[up_idx - 3] as u32;
                        let pred = prev_byte
                            .wrapping_add(upper_byte)
                            .wrapping_sub(upper_left_byte);
                        let pa = (pred.wrapping_sub(prev_byte) as i32).abs();
                        let pb = (pred.wrapping_sub(upper_byte) as i32).abs();
                        let pc = (pred.wrapping_sub(upper_left_byte) as i32).abs();
                        if pa <= pb && pa <= pc {
                            prev_byte
                        } else if pb <= pc {
                            upper_byte
                        } else {
                            upper_left_byte
                        }
                    } else {
                        prev_byte
                    };
                    let val = predicted.wrapping_sub(mem[src_pos] as u32) & 0xFF;
                    src_pos += 1;
                    mem[data_size + i] = val as u8;
                    prev_byte = val;
                    i += CHANNELS;
                }
            }
            let mut i = pos_r;
            while i + 2 < data_size {
                let g = mem[data_size + i + 1];
                mem[data_size + i] = mem[data_size + i].wrapping_add(g);
                mem[data_size + i + 2] = mem[data_size + i + 2].wrapping_add(g);
                i += 3;
            }
        }
        StandardFilter::Audio => {
            let data_size = regs[4] as usize;
            let channels = regs[0] as usize;
            write_le_u32(mem, VM_GLOBALMEMADDR + 0x20, data_size as u32);
            if data_size >= VM_GLOBALMEMADDR / 2 || channels == 0 {
                return;
            }
            let mut src_pos = 0usize;
            for cur_channel in 0..channels {
                let mut prev_byte: u32 = 0;
                let mut prev_delta: i32 = 0;
                let mut dif = [0u32; 7];
                let mut d1: i32 = 0;
                let mut d2: i32 = 0;
                let mut k1: i32 = 0;
                let mut k2: i32 = 0;
                let mut k3: i32 = 0;

                let mut i = cur_channel;
                let mut byte_count = 0usize;
                while i < data_size {
                    let d3 = d2;
                    d2 = prev_delta.wrapping_sub(d1);
                    d1 = prev_delta;

                    let pred_sum = (8u32.wrapping_mul(prev_byte) as i32)
                        .wrapping_add(k1.wrapping_mul(d1))
                        .wrapping_add(k2.wrapping_mul(d2))
                        .wrapping_add(k3.wrapping_mul(d3))
                        as u32;
                    let mut predicted = (pred_sum >> 3) & 0xFF;

                    let cur_byte = mem[src_pos];
                    src_pos += 1;

                    predicted = predicted.wrapping_sub(cur_byte as u32);
                    mem[data_size + i] = predicted as u8;
                    prev_delta = (predicted.wrapping_sub(prev_byte) as u8 as i8) as i32;
                    prev_byte = predicted;

                    let d = ((cur_byte as i8) as i32) << 3;
                    dif[0] = dif[0].wrapping_add(d.unsigned_abs());
                    dif[1] = dif[1].wrapping_add(d.wrapping_sub(d1).unsigned_abs());
                    dif[2] = dif[2].wrapping_add(d.wrapping_add(d1).unsigned_abs());
                    dif[3] = dif[3].wrapping_add(d.wrapping_sub(d2).unsigned_abs());
                    dif[4] = dif[4].wrapping_add(d.wrapping_add(d2).unsigned_abs());
                    dif[5] = dif[5].wrapping_add(d.wrapping_sub(d3).unsigned_abs());
                    dif[6] = dif[6].wrapping_add(d.wrapping_add(d3).unsigned_abs());

                    if (byte_count & 0x1F) == 0 {
                        let mut min_dif = dif[0];
                        let mut num_min_dif = 0usize;
                        dif[0] = 0;
                        for (j, slot) in dif.iter_mut().enumerate().skip(1) {
                            if *slot < min_dif {
                                min_dif = *slot;
                                num_min_dif = j;
                            }
                            *slot = 0;
                        }
                        match num_min_dif {
                            1 if k1 >= -16 => k1 -= 1,
                            2 if k1 < 16 => k1 += 1,
                            3 if k2 >= -16 => k2 -= 1,
                            4 if k2 < 16 => k2 += 1,
                            5 if k3 >= -16 => k3 -= 1,
                            6 if k3 < 16 => k3 += 1,
                            _ => {}
                        }
                    }

                    i += channels;
                    byte_count += 1;
                }
            }
        }
        StandardFilter::Upcase => {
            let data_size = regs[4] as usize;
            if data_size >= VM_GLOBALMEMADDR / 2 {
                return;
            }
            let mut src_pos = 0usize;
            let mut dest_pos = data_size;
            while src_pos < data_size {
                let mut cur_byte = mem[src_pos];
                src_pos += 1;
                if cur_byte == 2 && src_pos < data_size {
                    cur_byte = mem[src_pos];
                    src_pos += 1;
                    if cur_byte != 2 {
                        cur_byte = cur_byte.wrapping_sub(32);
                    }
                }
                mem[dest_pos] = cur_byte;
                dest_pos += 1;
            }
            write_le_u32(mem, VM_GLOBALMEMADDR + 0x1C, (dest_pos - data_size) as u32);
            write_le_u32(mem, VM_GLOBALMEMADDR + 0x20, data_size as u32);
        }
    }
}

#[inline]
fn get_operand(op: VmOp, byte_mode: bool, regs: &[u32; 8], mem: &[u8]) -> u32 {
    match op {
        VmOp::None => 0,
        VmOp::Int(v) => {
            if byte_mode {
                v & 0xFF
            } else {
                v
            }
        }
        VmOp::Reg(r) => {
            let v = regs[r as usize & 7];
            if byte_mode {
                v & 0xFF
            } else {
                v
            }
        }
        VmOp::RegMem { reg, base } => {
            let addr = match reg {
                Some(r) => regs[r as usize & 7].wrapping_add(base) as usize & VM_MEMMASK,
                None => base as usize & VM_MEMMASK,
            };
            if byte_mode {
                mem[addr] as u32
            } else {
                read_le_u32(mem, addr)
            }
        }
    }
}

#[inline]
fn set_operand(op: VmOp, byte_mode: bool, val: u32, regs: &mut [u32; 8], mem: &mut [u8]) {
    match op {
        VmOp::None | VmOp::Int(_) => {}
        VmOp::Reg(r) => {
            let idx = r as usize & 7;
            if byte_mode {
                regs[idx] = (regs[idx] & !0xFF) | (val & 0xFF);
            } else {
                regs[idx] = val;
            }
        }
        VmOp::RegMem { reg, base } => {
            let addr = match reg {
                Some(r) => regs[r as usize & 7].wrapping_add(base) as usize & VM_MEMMASK,
                None => base as usize & VM_MEMMASK,
            };
            if byte_mode {
                mem[addr] = val as u8;
            } else {
                write_le_u32(mem, addr, val);
            }
        }
    }
}

fn execute_bytecode(cmds: &[VmPreparedCommand], mem: &mut [u8], regs: &mut [u32; 8]) -> Result<()> {
    let mut ip = 0usize;
    let mut flags = 0u32;
    let mut steps = 0usize;

    while ip < cmds.len() {
        steps += 1;
        if steps > MAX_VM_OPS {
            return Err(NzbError::Archive(
                "RAR4 VM bytecode exceeded execution step limit".into(),
            ));
        }
        let cmd = cmds[ip];
        let bm = cmd.byte_mode;
        match cmd.opcode {
            // 00 MOV
            0 => {
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                set_operand(cmd.op1, bm, v2, regs, mem);
            }
            // 01 CMP
            1 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let res = v1.wrapping_sub(v2);
                flags = if res == 0 {
                    VM_FZ
                } else {
                    u32::from(res > v1) | (res & VM_FS)
                };
            }
            // 02 ADD
            2 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let mut res = v1.wrapping_add(v2);
                if bm {
                    res &= 0xFF;
                    flags = u32::from(res < v1)
                        | if res == 0 {
                            VM_FZ
                        } else if (res & 0x80) != 0 {
                            VM_FS
                        } else {
                            0
                        };
                } else {
                    flags = u32::from(res < v1) | if res == 0 { VM_FZ } else { res & VM_FS };
                }
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 03 SUB
            3 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let res = v1.wrapping_sub(v2);
                flags = if res == 0 {
                    VM_FZ
                } else {
                    u32::from(res > v1) | (res & VM_FS)
                };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 04 JZ
            4 => {
                if (flags & VM_FZ) != 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 05 JNZ
            5 => {
                if (flags & VM_FZ) == 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 06 INC
            6 => {
                let mut res = get_operand(cmd.op1, bm, regs, mem).wrapping_add(1);
                if bm {
                    res &= 0xFF;
                }
                set_operand(cmd.op1, bm, res, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            // 07 DEC
            7 => {
                let res = get_operand(cmd.op1, bm, regs, mem).wrapping_sub(1);
                set_operand(cmd.op1, bm, res, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            // 08 JMP
            8 => {
                ip = get_operand(cmd.op1, false, regs, mem) as usize;
                continue;
            }
            // 09 XOR
            9 => {
                let res = get_operand(cmd.op1, bm, regs, mem) ^ get_operand(cmd.op2, bm, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 10 AND
            10 => {
                let res = get_operand(cmd.op1, bm, regs, mem) & get_operand(cmd.op2, bm, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 11 OR
            11 => {
                let res = get_operand(cmd.op1, bm, regs, mem) | get_operand(cmd.op2, bm, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 12 TEST
            12 => {
                let res = get_operand(cmd.op1, bm, regs, mem) & get_operand(cmd.op2, bm, regs, mem);
                flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            // 13 JS
            13 => {
                if (flags & VM_FS) != 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 14 JNS
            14 => {
                if (flags & VM_FS) == 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 15 JB
            15 => {
                if (flags & VM_FC) != 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 16 JBE
            16 => {
                if (flags & (VM_FC | VM_FZ)) != 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 17 JA
            17 => {
                if (flags & (VM_FC | VM_FZ)) == 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 18 JAE
            18 => {
                if (flags & VM_FC) == 0 {
                    ip = get_operand(cmd.op1, false, regs, mem) as usize;
                    continue;
                }
            }
            // 19 PUSH
            19 => {
                regs[7] = regs[7].wrapping_sub(4);
                let val = get_operand(cmd.op1, false, regs, mem);
                write_le_u32(mem, regs[7] as usize, val);
            }
            // 20 POP
            20 => {
                let val = read_le_u32(mem, regs[7] as usize);
                set_operand(cmd.op1, false, val, regs, mem);
                regs[7] = regs[7].wrapping_add(4);
            }
            // 21 CALL
            21 => {
                regs[7] = regs[7].wrapping_sub(4);
                write_le_u32(mem, regs[7] as usize, (ip + 1) as u32);
                ip = get_operand(cmd.op1, false, regs, mem) as usize;
                continue;
            }
            // 22 RET
            22 => {
                if regs[7] as usize >= VM_MEMSIZE {
                    return Ok(());
                }
                let ret_ip = read_le_u32(mem, regs[7] as usize) as usize;
                regs[7] = regs[7].wrapping_add(4);
                ip = ret_ip;
                continue;
            }
            // 23 NOT
            23 => {
                let res = !get_operand(cmd.op1, bm, regs, mem);
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 24 SHL
            24 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let res = v1.wrapping_shl(v2);
                let carry = if v2 > 0 && ((v1.wrapping_shl(v2.wrapping_sub(1))) & 0x8000_0000) != 0
                {
                    VM_FC
                } else {
                    0
                };
                flags = (if res == 0 { VM_FZ } else { res & VM_FS }) | carry;
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 25 SHR
            25 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let res = v1.wrapping_shr(v2);
                let carry = if v2 > 0 {
                    v1.wrapping_shr(v2.wrapping_sub(1)) & VM_FC
                } else {
                    0
                };
                flags = (if res == 0 { VM_FZ } else { res & VM_FS }) | carry;
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 26 SAR
            26 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                let res = ((v1 as i32).wrapping_shr(v2)) as u32;
                let carry = if v2 > 0 {
                    v1.wrapping_shr(v2.wrapping_sub(1)) & VM_FC
                } else {
                    0
                };
                flags = (if res == 0 { VM_FZ } else { res & VM_FS }) | carry;
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 27 NEG
            27 => {
                let res = 0u32.wrapping_sub(get_operand(cmd.op1, bm, regs, mem));
                flags = if res == 0 {
                    VM_FZ
                } else {
                    VM_FC | (res & VM_FS)
                };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 28 PUSHA
            28 => {
                let mut sp = regs[7].wrapping_sub(4);
                for &r in regs.iter() {
                    write_le_u32(mem, sp as usize, r);
                    sp = sp.wrapping_sub(4);
                }
                regs[7] = regs[7].wrapping_sub(32);
            }
            // 29 POPA
            29 => {
                let mut sp = regs[7];
                for i in 0..8usize {
                    regs[7 - i] = read_le_u32(mem, sp as usize);
                    sp = sp.wrapping_add(4);
                }
            }
            // 30 PUSHF
            30 => {
                regs[7] = regs[7].wrapping_sub(4);
                write_le_u32(mem, regs[7] as usize, flags);
            }
            // 31 POPF
            31 => {
                flags = read_le_u32(mem, regs[7] as usize);
                regs[7] = regs[7].wrapping_add(4);
            }
            // 32 MOVZX
            32 => {
                let v2 = get_operand(cmd.op2, true, regs, mem) & 0xFF;
                set_operand(cmd.op1, false, v2, regs, mem);
            }
            // 33 MOVSX
            33 => {
                let v2 = ((get_operand(cmd.op2, true, regs, mem) as u8) as i8) as i32 as u32;
                set_operand(cmd.op1, false, v2, regs, mem);
            }
            // 34 XCHG
            34 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let v2 = get_operand(cmd.op2, bm, regs, mem);
                set_operand(cmd.op1, bm, v2, regs, mem);
                set_operand(cmd.op2, bm, v1, regs, mem);
            }
            // 35 MUL
            35 => {
                let res = get_operand(cmd.op1, bm, regs, mem)
                    .wrapping_mul(get_operand(cmd.op2, bm, regs, mem));
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 36 DIV
            36 => {
                let denom = get_operand(cmd.op2, bm, regs, mem);
                if let Some(res) = get_operand(cmd.op1, bm, regs, mem).checked_div(denom) {
                    set_operand(cmd.op1, bm, res, regs, mem);
                }
            }
            // 37 ADC
            37 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let fc = flags & VM_FC;
                let mut res = v1
                    .wrapping_add(get_operand(cmd.op2, bm, regs, mem))
                    .wrapping_add(fc);
                if bm {
                    res &= 0xFF;
                }
                flags = u32::from(res < v1 || (res == v1 && fc != 0))
                    | if res == 0 { VM_FZ } else { res & VM_FS };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 38 SBB
            38 => {
                let v1 = get_operand(cmd.op1, bm, regs, mem);
                let fc = flags & VM_FC;
                let mut res = v1
                    .wrapping_sub(get_operand(cmd.op2, bm, regs, mem))
                    .wrapping_sub(fc);
                if bm {
                    res &= 0xFF;
                }
                flags = u32::from(res > v1 || (res == v1 && fc != 0))
                    | if res == 0 { VM_FZ } else { res & VM_FS };
                set_operand(cmd.op1, bm, res, regs, mem);
            }
            // 39 PRINT (debug no-op in release unpackers)
            39 => {}
            _ => {
                return Err(NzbError::Archive(format!(
                    "Invalid RAR4 VM opcode {}",
                    cmd.opcode
                )));
            }
        }
        ip += 1;
    }
    Ok(())
}
