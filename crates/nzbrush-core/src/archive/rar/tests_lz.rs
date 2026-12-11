use super::*;

#[path = "tests_lz/lz_and_ppmd.rs"]
mod lz_and_ppmd;
#[path = "tests_lz/vm_filters.rs"]
mod vm_filters;

/// Build a spec-compliant RAR 2.9 (`UnpVer == 29`) compressed stream exercising:
/// - `sym == 16` 3-bit repeat counts (`3..=10`), which failed under the old 2-bit bug;
/// - mid-stream table reload (`sym == 256`, `bit0 = 1`) with `keep_old = 1`;
/// - `prev_low_dist = 0` reset across table reloads verified via `low_dist == 16`.
pub(crate) fn build_rar29_sym16_and_keep_old_fixture() -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut cur = 0u8;
    let mut bits_in = 0u8;
    let mut wb = |val: u32, n: usize| {
        for i in (0..n).rev() {
            cur = (cur << 1) | (((val >> i) & 1) as u8);
            bits_in += 1;
            if bits_in == 8 {
                out.push(cur);
                cur = 0;
                bits_in = 0;
            }
        }
    };
    let flush_align = |out: &mut Vec<u8>, cur: &mut u8, bits_in: &mut u8| {
        if *bits_in > 0 {
            out.push(*cur << (8 - *bits_in));
            *cur = 0;
            *bits_in = 0;
        }
    };

    // Block 1: is_ppmd = 0, keep_old = 0
    wb(0, 1);
    wb(0, 1);
    // Pre-table (20 x 4 bits): 8 symbols (0, 3, 4, 5, 8, 9, 16, 19) with length 3 -> Kraft = 1.0
    let mut pre = [0u8; 20];
    for &s in &[0usize, 3, 4, 5, 8, 9, 16, 19] {
        pre[s] = 3;
    }
    for &l in &pre {
        wb(l as u32, 4);
    }
    let wpre = |w: &mut dyn FnMut(u32, usize), sym: usize| {
        let code = match sym {
            0 => 0,
            3 => 1,
            4 => 2,
            5 => 3,
            8 => 4,
            9 => 5,
            16 => 6,
            19 => 7,
            _ => unreachable!(),
        };
        w(code, 3);
    };
    // Main (299): 0..248 -> 8 (via sym 16 3-bit repeats!), 248..257 -> 9 (via sym 16),
    // 257..271 -> 0 (14 via sym 19), 271..278 -> 9 (via sym 16), 278..299 -> 0 (21 via sym 19)
    wpre(&mut wb, 8);
    for _ in 0..24 {
        wpre(&mut wb, 16);
        wb(7, 3); // 7 + 3 = 10 repeats
    }
    wpre(&mut wb, 16);
    wb(4, 3); // 4 + 3 = 7 repeats (total 1 + 240 + 7 = 248)
    wpre(&mut wb, 9);
    wpre(&mut wb, 16);
    wb(5, 3); // 5 + 3 = 8 repeats (total 9: 248..257)
    wpre(&mut wb, 19);
    wb(14 - 11, 7);
    wpre(&mut wb, 9);
    wpre(&mut wb, 16);
    wb(3, 3); // 3 + 3 = 6 repeats (total 7: 271..278)
    wpre(&mut wb, 19);
    wb(21 - 11, 7);

    // Dist (60): 0..16 -> 4 (1 + 10 + 5), 16..60 -> 0 (44 via sym 19)
    wpre(&mut wb, 4);
    wpre(&mut wb, 16);
    wb(7, 3);
    wpre(&mut wb, 16);
    wb(2, 3);
    wpre(&mut wb, 19);
    wb(44 - 11, 7);

    // Low-dist (17): 0..15 -> 4 (1 + 10 + 4), 15..17 -> 5 (so ld=16 has 5-bit code 11111)
    wpre(&mut wb, 4);
    wpre(&mut wb, 16);
    wb(7, 3);
    wpre(&mut wb, 16);
    wb(1, 3);
    wpre(&mut wb, 5);
    wpre(&mut wb, 5);

    // Rep-len (28): 0..8 -> 3 (1 + 7), 8..28 -> 0 (20 via sym 19)
    wpre(&mut wb, 3);
    wpre(&mut wb, 16);
    wb(4, 3);
    wpre(&mut wb, 19);
    wb(20 - 11, 7);

    // Block 1 payload: 48 distinct literals 0x20..0x50
    let mut expected = Vec::new();
    for b in 0x20u8..0x50u8 {
        wb(b as u32, 8);
        expected.push(b);
    }
    // Match sym 274 (code 0x1FC, 9 bits -> len = 6), dist_slot = 10 (code 10, 4 bits -> base 32+1=33),
    // low_dist = 7 (code 0111, 4 bits) -> dist = 40; sets prev_low_dist = 7!
    wb(0x1FC, 9);
    wb(10, 4);
    wb(7, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 40];
        expected.push(b);
    }
    // End of Block 1 with table reload: sym 256 (code 0x1F8, 9 bits), bit0 = 1
    wb(0x1F8, 9);
    wb(1, 1);
    drop(wb);
    flush_align(&mut out, &mut cur, &mut bits_in);

    // Block 2: is_ppmd = 0, keep_old = 1 (preserve all 404 table entries via 404 delta-0s)
    let mut wb2 = |val: u32, n: usize| {
        for i in (0..n).rev() {
            cur = (cur << 1) | (((val >> i) & 1) as u8);
            bits_in += 1;
            if bits_in == 8 {
                out.push(cur);
                cur = 0;
                bits_in = 0;
            }
        }
    };
    wb2(0, 1);
    wb2(1, 1);
    // Pre-table: sym 0 -> len 1 (code 0), sym 1 -> len 1 (code 1)
    let mut pre2 = [0u8; 20];
    pre2[0] = 1;
    pre2[1] = 1;
    for &l in &pre2 {
        wb2(l as u32, 4);
    }
    for _ in 0..404 {
        wb2(0, 1);
    }
    // Immediately emit match sym 274 (len 6), dist_slot = 10 (base 33), low_dist = 16 (code 11111, 5 bits).
    // Because `read_tables29` MUST reset `prev_low_dist = 0`, dist == 33 (NOT 40!).
    wb2(0x1FC, 9);
    wb2(10, 4);
    wb2(0b11111, 5);
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }
    // Emit one more match using the active `low_dist_rep_count` (still 0 -> dist = 33, len = 6)
    wb2(0x1FC, 9);
    wb2(10, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }
    // End of file: sym 256 (0x1F8), bit0 = 0, bit1 = 1
    wb2(0x1F8, 9);
    wb2(0, 1);
    wb2(1, 1);
    drop(wb2);
    flush_align(&mut out, &mut cur, &mut bits_in);

    (out, expected)
}

// ============================================================================
// RAR4 v29 VM Filter Engine, PPMd-H, Encrypted -hp Error, and P3-2/P3-3 Tests
// ============================================================================

/// Helper: encode a `RarVM::ReadData` vint into a bit vector.
fn push_vm_bits(bits: &mut Vec<bool>, val: u32, n: usize) {
    for i in (0..n).rev() {
        bits.push(((val >> i) & 1) != 0);
    }
}

fn push_vm_data(bits: &mut Vec<bool>, val: u32) {
    if val < 16 {
        push_vm_bits(bits, 0, 2);
        push_vm_bits(bits, val, 4);
    } else if val < 256 {
        push_vm_bits(bits, 1, 2);
        push_vm_bits(bits, val, 8);
    } else if val < 65536 {
        push_vm_bits(bits, 2, 2);
        push_vm_bits(bits, val, 16);
    } else {
        push_vm_bits(bits, 3, 2);
        push_vm_bits(bits, val, 32);
    }
}

fn pack_vm_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len().div_ceil(8));
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1 << (7 - i);
            }
        }
        out.push(byte);
    }
    out
}

/// Build a standard filter stub matching exact `(len, CRC32)` and byte-0 XOR checksum.
fn make_std_filter_stub(len: usize, prefix: [u8; 6]) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[..6].copy_from_slice(&prefix);
    v
}

const STD_STUB_E8: (usize, [u8; 6]) = (53, [0x77, 0xa2, 0x72, 0x79, 0xde, 0x00]);
const STD_STUB_E8E9: (usize, [u8; 6]) = (57, [0xcd, 0x17, 0x08, 0x70, 0xa2, 0x00]);
const STD_STUB_ITANIUM: (usize, [u8; 6]) = (120, [0x86, 0x42, 0xef, 0x03, 0x28, 0x00]);
const STD_STUB_DELTA: (usize, [u8; 6]) = (29, [0x44, 0x53, 0x42, 0xee, 0xbb, 0x00]);
const STD_STUB_RGB: (usize, [u8; 6]) = (149, [0x74, 0x96, 0x27, 0x2b, 0xee, 0x00]);
const STD_STUB_AUDIO: (usize, [u8; 6]) = (216, [0x73, 0xed, 0x24, 0x51, 0xeb, 0x00]);
const STD_STUB_UPCASE: (usize, [u8; 6]) = (40, [0x41, 0x87, 0x46, 0xe2, 0x62, 0x00]);

/// Minimal RAR 2.9 VM bytecode assembler for self-contained unit tests.
struct TestVmAsm {
    bits: Vec<bool>,
}

#[derive(Clone, Copy)]
enum TestVmOp {
    Reg(u8),
    Int(u32),
    MemReg(u8),
    MemRegOff(u8, u32),
    MemAbs(u32),
}

impl TestVmAsm {
    fn new(static_data: &[u8]) -> Self {
        let mut a = Self { bits: Vec::new() };
        if static_data.is_empty() {
            push_vm_bits(&mut a.bits, 0, 1);
        } else {
            push_vm_bits(&mut a.bits, 1, 1);
            push_vm_data(&mut a.bits, (static_data.len() - 1) as u32);
            for &b in static_data {
                push_vm_bits(&mut a.bits, b as u32, 8);
            }
        }
        a
    }

    fn emit_op(&mut self, op: TestVmOp, byte_mode: bool) {
        match op {
            TestVmOp::Reg(r) => {
                push_vm_bits(&mut self.bits, 1, 1);
                push_vm_bits(&mut self.bits, r as u32, 3);
            }
            TestVmOp::Int(v) => {
                push_vm_bits(&mut self.bits, 0, 2);
                if byte_mode {
                    push_vm_bits(&mut self.bits, v & 0xFF, 8);
                } else {
                    push_vm_data(&mut self.bits, v);
                }
            }
            TestVmOp::MemReg(r) => {
                push_vm_bits(&mut self.bits, 0b010, 3);
                push_vm_bits(&mut self.bits, r as u32, 3);
            }
            TestVmOp::MemRegOff(r, off) => {
                push_vm_bits(&mut self.bits, 0b0110, 4);
                push_vm_bits(&mut self.bits, r as u32, 3);
                push_vm_data(&mut self.bits, off);
            }
            TestVmOp::MemAbs(addr) => {
                push_vm_bits(&mut self.bits, 0b0111, 4);
                push_vm_data(&mut self.bits, addr);
            }
        }
    }

    fn emit_opcode(&mut self, op: u8) {
        if op < 8 {
            push_vm_bits(&mut self.bits, op as u32, 4);
        } else {
            push_vm_bits(&mut self.bits, (op + 24) as u32, 6);
        }
    }

    fn op0(&mut self, op: u8) {
        self.emit_opcode(op);
    }

    fn op1(&mut self, op: u8, bm: Option<bool>, a1: TestVmOp) {
        self.emit_opcode(op);
        if let Some(b) = bm {
            push_vm_bits(&mut self.bits, u32::from(b), 1);
        }
        self.emit_op(a1, bm.unwrap_or(false));
    }

    fn op2(&mut self, op: u8, bm: Option<bool>, a1: TestVmOp, a2: TestVmOp) {
        self.emit_opcode(op);
        if let Some(b) = bm {
            push_vm_bits(&mut self.bits, u32::from(b), 1);
        }
        let byte_mode = bm.unwrap_or(false);
        self.emit_op(a1, byte_mode);
        self.emit_op(a2, byte_mode);
    }

    fn finish(self) -> Vec<u8> {
        let body = pack_vm_bits(&self.bits);
        let xor = body.iter().fold(0u8, |a, &b| a ^ b);
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(xor);
        out.extend_from_slice(&body);
        out
    }
}

/// Build a RAR 2.9 `AddVMCode` descriptor `(first_byte_hi, desc_bytes)`.
fn build_vm_descriptor(
    filt_pos_opt: Option<u32>,
    rel_block_start: u32,
    block_length_opt: Option<u32>,
    init_regs: &[(usize, u32)],
    new_vm_code: Option<&[u8]>,
    extra_global_data: Option<&[u8]>,
) -> (u8, Vec<u8>) {
    let mut fb = 0u8;
    let mut bits = Vec::new();
    if let Some(fp) = filt_pos_opt {
        fb |= 0x80;
        push_vm_data(&mut bits, fp);
    }
    let start_val = if rel_block_start >= 258 {
        fb |= 0x40;
        rel_block_start - 258
    } else {
        rel_block_start
    };
    push_vm_data(&mut bits, start_val);
    if let Some(len) = block_length_opt {
        fb |= 0x20;
        push_vm_data(&mut bits, len);
    }
    if !init_regs.is_empty() {
        fb |= 0x10;
        let mut mask = 0u32;
        for &(r, _) in init_regs {
            mask |= 1 << r;
        }
        push_vm_bits(&mut bits, mask, 7);
        for r in 0..7 {
            if let Some(&(_, v)) = init_regs.iter().find(|&&(idx, _)| idx == r) {
                push_vm_data(&mut bits, v);
            }
        }
    }
    if let Some(code) = new_vm_code {
        push_vm_data(&mut bits, code.len() as u32);
        for &b in code {
            push_vm_bits(&mut bits, b as u32, 8);
        }
    }
    if let Some(gdata) = extra_global_data {
        fb |= 0x08;
        push_vm_data(&mut bits, gdata.len() as u32);
        for &b in gdata {
            push_vm_bits(&mut bits, b as u32, 8);
        }
    }
    (fb, pack_vm_bits(&bits))
}

/// Minimal RAR 2.9 LZ bitstream writer supporting literals, RLE matches (`sym 271..=277` + `dist 1`),
/// VM filter blocks (`sym 257`), and end-of-block / end-of-file markers (`sym 256`).
struct TestRar29LzWriter {
    out: Vec<u8>,
    cur: u8,
    bits_in: u8,
}

impl TestRar29LzWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            cur: 0,
            bits_in: 0,
        }
    }

    fn wb(&mut self, val: u32, n: usize) {
        for i in (0..n).rev() {
            self.cur = (self.cur << 1) | (((val >> i) & 1) as u8);
            self.bits_in += 1;
            if self.bits_in == 8 {
                self.out.push(self.cur);
                self.cur = 0;
                self.bits_in = 0;
            }
        }
    }

    fn align_byte(&mut self) {
        if self.bits_in > 0 {
            self.out.push(self.cur << (8 - self.bits_in));
            self.cur = 0;
            self.bits_in = 0;
        }
    }

    /// Write a fresh RAR 2.9 LZ Huffman table header supporting:
    /// - literals `0..248`: 8-bit codes `0x00..=0xF7`
    /// - literals `248..256`: 9-bit codes `0x1F0..=0x1F7`
    /// - `sym 256` (EOB/EOF): 9-bit code `0x1F8`
    /// - `sym 257` (VM filter): 9-bit code `0x1F9`
    /// - `sym 271..277` (match len 3..=8): 9-bit codes `0x1FA..=0x1FF`
    /// - `dist_slot 0..16`: 4-bit codes `0..15`
    fn write_lz_header(&mut self) {
        self.align_byte();
        self.wb(0, 1); // is_ppmd = 0
        self.wb(0, 1); // keep_old = 0
        let mut pre = [0u8; 20];
        for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
            pre[s] = 3;
        }
        for &l in &pre {
            self.wb(l as u32, 4);
        }
        let wpre = |w: &mut Self, sym: usize| {
            let code = match sym {
                0 => 0,
                3 => 1,
                4 => 2,
                8 => 3,
                9 => 4,
                16 => 5,
                18 => 6,
                19 => 7,
                _ => unreachable!(),
            };
            w.wb(code, 3);
        };
        let wzeros = |w: &mut Self, mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                wpre(w, 19);
                w.wb((c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                wpre(w, 18);
                w.wb((c - 3) as u32, 3);
                cnt -= c;
            }
            for _ in 0..cnt {
                wpre(w, 0);
            }
        };
        // Main (299): 0..248 -> 8, 248..258 -> 9 (10 syms), 258..271 -> 0 (13), 271..277 -> 9 (6 syms), 277..299 -> 0 (22)
        // Kraft sum = 248/256 + 16/512 = 1.0
        for _ in 0..248 {
            wpre(self, 8);
        }
        for _ in 0..10 {
            wpre(self, 9);
        }
        wzeros(self, 13);
        for _ in 0..6 {
            wpre(self, 9);
        }
        wzeros(self, 299 - 277);
        // Dist (60): 0..16 -> 4, rest 0
        for _ in 0..16 {
            wpre(self, 4);
        }
        wzeros(self, 60 - 16);
        // Low dist (17): 0..16 -> 4, 16 -> 0
        for _ in 0..16 {
            wpre(self, 4);
        }
        wzeros(self, 1);
        // Rep len (28): 0..8 -> 3, rest 0
        for _ in 0..8 {
            wpre(self, 3);
        }
        wzeros(self, 28 - 8);
    }

    fn write_lit(&mut self, b: u8) {
        if b < 248 {
            self.wb(b as u32, 8);
        } else {
            self.wb((0x1F0 + (b as usize - 248)) as u32, 9);
        }
    }

    fn write_literals(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_lit(b);
        }
    }

    /// Emit `count` copies of the last byte using RLE matches (`dist = 1`, `len = 8`).
    fn write_repeat_last_byte(&mut self, mut count: usize) {
        while count >= 8 {
            self.wb(0x1FF, 9); // sym 276 -> len = 8
            self.wb(0, 4); // dist_slot 0 -> dist = 1
            count -= 8;
        }
        while count >= 3 {
            self.wb((0x1FA + (count - 3)) as u32, 9);
            self.wb(0, 4);
            count = 0;
        }
        assert_eq!(count, 0);
    }

    fn write_vm_block(&mut self, first_byte_hi: u8, vm_desc: &[u8]) {
        self.wb(0x1F9, 9); // sym 257
        let len = vm_desc.len();
        if len <= 6 {
            self.wb(((first_byte_hi & 0xF8) | ((len - 1) as u8)) as u32, 8);
        } else if len < 256 + 7 {
            self.wb(((first_byte_hi & 0xF8) | 6) as u32, 8);
            self.wb((len - 7) as u32, 8);
        } else {
            self.wb(((first_byte_hi & 0xF8) | 7) as u32, 8);
            self.wb(len as u32, 16);
        }
        for &b in vm_desc {
            self.wb(b as u32, 8);
        }
    }

    fn write_table_switch(&mut self) {
        self.wb(0x1F8, 9); // sym 256
        self.wb(1, 1); // bit0 = 1 -> ReadTables29
        self.align_byte();
    }

    fn write_eof(&mut self, new_table: bool) {
        self.wb(0x1F8, 9); // sym 256
        self.wb(0, 1); // bit0 = 0 -> EOF
        self.wb(u32::from(new_table), 1);
        self.align_byte();
    }

    fn finish(mut self) -> Vec<u8> {
        self.align_byte();
        self.out
    }
}
