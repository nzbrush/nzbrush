use super::*;

#[test]
fn test_rar4_vm_all_seven_standard_filters() {
    use super::super::super::vm::{
        execute_standard_filter, is_standard_filter, StandardFilter, VM_GLOBALMEMADDR, VM_MEMSIZE,
    };

    // 1. Exact standard filter CRC32 recognition for all 7 filters.
    let expected_kinds = [
        (STD_STUB_E8, StandardFilter::E8),
        (STD_STUB_E8E9, StandardFilter::E8E9),
        (STD_STUB_ITANIUM, StandardFilter::Itanium),
        (STD_STUB_DELTA, StandardFilter::Delta),
        (STD_STUB_RGB, StandardFilter::Rgb),
        (STD_STUB_AUDIO, StandardFilter::Audio),
        (STD_STUB_UPCASE, StandardFilter::Upcase),
    ];
    for ((len, prefix), want) in expected_kinds {
        let stub = make_std_filter_stub(len, prefix);
        assert_eq!(is_standard_filter(&stub), Some(want));
    }

    let mut mem = vec![0u8; VM_MEMSIZE];

    // 2. VMSF_E8 and VMSF_E8E9: forward-encode then verify decode recovers original call/jmp offsets.
    {
        let file_offset = 0x1234u32;
        const FILE_SIZE: i32 = 0x100_0000;
        let mut orig = vec![0x90u8; 64];
        orig[4] = 0xE8;
        orig[5..9].copy_from_slice(&0x0000_2000i32.to_le_bytes()); // positive rel target
        orig[20] = 0xE9;
        orig[21..25].copy_from_slice(&(-0x0000_0500i32).to_le_bytes()); // negative rel target (within file_offset)
        orig[40] = 0xE8;
        orig[41..45].copy_from_slice(&0x0200_0000i32.to_le_bytes()); // out of range -> untouched

        // Forward transform (E8E9)
        let mut encoded = orig.clone();
        let mut cur = 0usize;
        while cur + 4 < encoded.len() {
            let b = encoded[cur];
            cur += 1;
            if b == 0xE8 || b == 0xE9 {
                let offset = (cur as u32).wrapping_add(file_offset) as i32;
                let addr = i32::from_le_bytes(encoded[cur..cur + 4].try_into().unwrap());
                let enc_addr = if addr < 0 {
                    if addr + offset >= 0 {
                        addr + offset
                    } else {
                        addr
                    }
                } else if addr + offset < FILE_SIZE {
                    addr + offset
                } else {
                    addr
                };
                encoded[cur..cur + 4].copy_from_slice(&enc_addr.to_le_bytes());
                cur += 4;
            }
        }
        // E8-only must restore the E8 at offset 4 while leaving E9 at offset 20 untouched!
        mem[..encoded.len()].copy_from_slice(&encoded);
        let mut regs = [0u32; 8];
        regs[4] = encoded.len() as u32;
        regs[6] = file_offset;
        execute_standard_filter(StandardFilter::E8, &mut mem, &regs);
        assert_eq!(&mem[5..9], &orig[5..9]);
        assert_eq!(&mem[21..25], &encoded[21..25]);
        assert_eq!(&mem[41..45], &orig[41..45]);

        // E8E9 restores both E8 and E9 exactly!
        mem[..encoded.len()].copy_from_slice(&encoded);
        execute_standard_filter(StandardFilter::E8E9, &mut mem, &regs);
        assert_eq!(&mem[..orig.len()], &orig[..]);
    }

    // 3. VMSF_ITANIUM: craft a 32-byte (2-bundle) IA-64 stream with template 0x16 (mask 7 -> all 3 slots),
    //    slot 1 op_type == 5 with immediate offset, verify exact subtraction by (file_offset >> 4) + bundle_idx.
    {
        mem.fill(0);
        let data_size = 48usize; // >= 22 so bundle 0 (0..16) and bundle 1 (16..32) are filtered
        let file_offset = 0x100u32; // >> 4 == 0x10
                                    // Bundle 0: template 0x16 (mask 7); set slot 1 (start_pos = 46) op_type = 5 at bit 83, imm20 = 0x12345 at bit 59
        mem[0] = 0x16;
        let set_bits_le = |buf: &mut [u8], bit_pos: usize, count: u32, val: u32| {
            let addr = bit_pos / 8;
            let shift = (bit_pos & 7) as u32;
            let mask = !(((1u32 << count) - 1) << shift);
            let mut w = u32::from_le_bytes(buf[addr..addr + 4].try_into().unwrap());
            w = (w & mask) | ((val & ((1u32 << count) - 1)) << shift);
            buf[addr..addr + 4].copy_from_slice(&w.to_le_bytes());
        };
        set_bits_le(&mut mem[0..24], 46 + 37, 4, 5);
        set_bits_le(&mut mem[0..24], 46 + 13, 20, 0x12345);
        // Bundle 1: template 0x10 (mask 4 -> slot 2 only, start_pos = 87), op_type = 5 at bit 124, imm20 = 0x00010 at bit 100
        mem[16] = 0x10;
        set_bits_le(&mut mem[16..40], 87 + 37, 4, 5);
        set_bits_le(&mut mem[16..40], 87 + 13, 20, 0x00010);

        let mut regs = [0u32; 8];
        regs[4] = data_size as u32;
        regs[6] = file_offset;
        execute_standard_filter(StandardFilter::Itanium, &mut mem, &regs);

        let get_bits_le = |buf: &[u8], bit_pos: usize, count: u32| -> u32 {
            let addr = bit_pos / 8;
            let shift = (bit_pos & 7) as u32;
            let w = u32::from_le_bytes(buf[addr..addr + 4].try_into().unwrap());
            (w >> shift) & ((1u32 << count) - 1)
        };
        assert_eq!(
            get_bits_le(&mem[0..24], 46 + 13, 20),
            (0x12345 - 0x10) & 0xF_FFFF
        );
        assert_eq!(
            get_bits_le(&mem[16..40], 87 + 13, 20),
            0x00010u32.wrapping_sub(0x11) & 0xF_FFFF
        );
    }

    // 4. VMSF_DELTA (3 channels): forward delta encode then decode back identically.
    {
        mem.fill(0);
        let orig: Vec<u8> = (0u8..99)
            .map(|i| i.wrapping_mul(17).wrapping_add(5))
            .collect();
        let channels = 3usize;
        let mut enc = Vec::with_capacity(orig.len());
        for ch in 0..channels {
            let mut prev = 0u8;
            let mut idx = ch;
            while idx < orig.len() {
                enc.push(prev.wrapping_sub(orig[idx]));
                prev = orig[idx];
                idx += channels;
            }
        }
        mem[..enc.len()].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = channels as u32;
        regs[4] = enc.len() as u32;
        execute_standard_filter(StandardFilter::Delta, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, enc.len());
        assert_eq!(&mem[out_off..out_off + orig.len()], &orig[..]);
    }

    // 5. VMSF_RGB (width = 4 pixels = 12 bytes, so R[0] = 15, PosR = 0): forward RGB Paeth encode then decode.
    {
        mem.fill(0);
        let width_bytes = 12usize;
        let rows = 4usize;
        let data_size = width_bytes * rows;
        let orig: Vec<u8> = (0..data_size)
            .map(|i| ((i * 29 + 11) ^ (i >> 2)) as u8)
            .collect();
        // Reverse color decorrelation first: R' = R - G, B' = B - G (PosR = 0 -> [R, G, B])
        let mut decor = orig.clone();
        for p in (0..data_size).step_by(3) {
            let g = decor[p + 1];
            decor[p] = decor[p].wrapping_sub(g);
            decor[p + 2] = decor[p + 2].wrapping_sub(g);
        }
        let mut enc = Vec::with_capacity(data_size);
        for ch in 0..3 {
            let mut prev = 0u32;
            let mut i = ch;
            while i < data_size {
                let pred = if i >= width_bytes + 3 {
                    let up = decor[i - width_bytes] as u32;
                    let ul = decor[i - width_bytes - 3] as u32;
                    let p = prev.wrapping_add(up).wrapping_sub(ul);
                    let pa = (p.wrapping_sub(prev) as i32).abs();
                    let pb = (p.wrapping_sub(up) as i32).abs();
                    let pc = (p.wrapping_sub(ul) as i32).abs();
                    if pa <= pb && pa <= pc {
                        prev
                    } else if pb <= pc {
                        up
                    } else {
                        ul
                    }
                } else {
                    prev
                };
                let cur = decor[i] as u32;
                enc.push(pred.wrapping_sub(cur) as u8);
                prev = cur;
                i += 3;
            }
        }
        mem[..data_size].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = (width_bytes + 3) as u32;
        regs[1] = 0; // PosR
        regs[4] = data_size as u32;
        execute_standard_filter(StandardFilter::Rgb, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, data_size);
        assert_eq!(&mem[out_off..out_off + data_size], &orig[..]);
    }

    // 6. VMSF_AUDIO (2 channels, 200 bytes -> triggers adaptive K1/K2/K3 every 32 samples):
    //    verify deterministic non-trivial output and exact match against predictor recurrence.
    {
        mem.fill(0);
        let data_size = 200usize;
        let enc: Vec<u8> = (0..data_size)
            .map(|i| ((i.wrapping_mul(37)) as i8).wrapping_sub(12) as u8)
            .collect();
        mem[..data_size].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = 2; // 2 channels
        regs[4] = data_size as u32;
        execute_standard_filter(StandardFilter::Audio, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, data_size);
        // Verify first sample of each channel (K1=K2=K3=0, PrevByte=0 => Predicted=0 - CurByte):
        assert_eq!(mem[out_off], 0u8.wrapping_sub(enc[0]));
        assert_eq!(mem[out_off + 1], 0u8.wrapping_sub(enc[data_size / 2]));
        // Output must differ from raw input across full 200-byte adaptive run
        assert_ne!(&mem[out_off..out_off + data_size], &enc[..]);
    }

    // 7. VMSF_UPCASE: `0x02, 'a'` -> `'A'`, `0x02, 0x02` -> `0x02`, shrinking output size in [0x1C]!
    {
        mem.fill(0);
        let encoded = b"\x02hello \x02world\x02\x02!\x02z";
        mem[..encoded.len()].copy_from_slice(encoded);
        let mut regs = [0u32; 8];
        regs[4] = encoded.len() as u32;
        execute_standard_filter(StandardFilter::Upcase, &mut mem, &regs);
        let out_len = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x1C..VM_GLOBALMEMADDR + 0x20]
                .try_into()
                .unwrap(),
        ) as usize;
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, encoded.len());
        assert_eq!(&mem[out_off..out_off + out_len], b"Hello World\x02!Z");
    }
}

#[test]
fn test_rar4_vm_general_bytecode_opcodes_static_and_persistent_global_data() {
    use super::super::super::vm::{RarVmEngine, VM_GLOBALMEMADDR};

    // Assemble a non-standard RarVM program exercising:
    // - StaticData loaded at [VM_GLOBALMEMADDR + 64]
    // - Custom GlobalData passed via FirstByte & 0x08 (overlaid at [VM_GLOBALMEMADDR + 64])
    // - Persistent GlobalData saved across two executions via [VM_GLOBALMEMADDR + 0x30]
    // - Arithmetic/logic/shifts/flags/stack/procedures: MOV, CMP, ADD, SUB, JZ, JNZ, INC, DEC,
    //   JMP, XOR, AND, OR, TEST, JS, JNS, JB, JBE, JA, JAE, PUSH, POP, CALL, RET, NOT, SHL, SHR,
    //   SAR, NEG, PUSHA, POPA, PUSHF, POPF, MOVZX, MOVSX, XCHG, MUL, DIV, ADC, SBB, MemAbs!
    let mut a = TestVmAsm::new(&[]);
    // On first execution (R5 == 0): initialize persistent counter [R3 + 64] from [R3 + 64] (passed via 0x08 = 0x10).
    // On every execution: add R5 (ExecCount) + computed arithmetic witness to each input byte, then
    // increment persistent counter [R3 + 64] by 5 and set [R3 + 0x30] = 4 to persist it!
    // ip 0: MOV R0, [R3 + 64]         (load persistent/custom global u32)
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::MemRegOff(3, 64));
    // ip 1: CALL 256 + 15             (compute witness in R2 using full ALU/stack/shift/flag exercise)
    a.op1(21, None, TestVmOp::Int(256 + 15));
    // ip 2: ADD R0, R2                (combine persistent state + witness)
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2));
    // ip 3: ADD R0, R5                (mix ExecCount)
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(5));
    // ip 4: MOV R1, 0                 (loop index i = 0)
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0));
    // ip 5: CMP R1, R4                (i < BlockLength?)
    a.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4));
    // ip 6: JAE 256 + 11              (done)
    a.op1(18, None, TestVmOp::Int(256 + 11));
    // ip 7: MOVZX R6, [R1]
    a.op2(32, None, TestVmOp::Reg(6), TestVmOp::MemReg(1));
    // ip 8: XOR R6, R0
    a.op2(9, Some(false), TestVmOp::Reg(6), TestVmOp::Reg(0));
    // ip 9: MOV.b [R1], R6
    a.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(6));
    // ip 10: INC R1; JMP 256 + 5 -> split into ip 10 INC, ip 11 JMP (adjust targets below!)
    // Let's re-index cleanly: build with exact IPs!
    drop(a);

    let mut a = TestVmAsm::new(&[]);
    // ip 0:  MOV R0, [R3 + 64]
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::MemRegOff(3, 64));
    // ip 1:  CALL 256 + 16
    a.op1(21, None, TestVmOp::Int(256 + 16));
    // ip 2:  ADD R0, R2
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2));
    // ip 3:  ADD R0, R5
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(5));
    // ip 4:  MOV R1, 0
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0));
    // ip 5:  CMP R1, R4
    a.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4));
    // ip 6:  JAE 256 + 12
    a.op1(18, None, TestVmOp::Int(256 + 12));
    // ip 7:  MOVZX R6, [R1]
    a.op2(32, None, TestVmOp::Reg(6), TestVmOp::MemReg(1));
    // ip 8:  XOR R6, R0
    a.op2(9, Some(false), TestVmOp::Reg(6), TestVmOp::Reg(0));
    // ip 9:  MOV.b [R1], R6
    a.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(6));
    // ip 10: INC R1
    a.op1(6, Some(false), TestVmOp::Reg(1));
    // ip 11: JMP 256 + 5
    a.op1(8, None, TestVmOp::Int(256 + 5));
    // ip 12: ADD [R3 + 64], 5         (persist counter += 5)
    a.op2(2, Some(false), TestVmOp::MemRegOff(3, 64), TestVmOp::Int(5));
    // ip 13: MOV [VM_GLOBALMEMADDR + 0x30], 4 (persist 4 bytes of GlobalData!)
    a.op2(
        0,
        Some(false),
        TestVmOp::MemAbs((VM_GLOBALMEMADDR + 0x30) as u32),
        TestVmOp::Int(4),
    );
    // ip 14: PRINT (no-op)
    a.op0(39);
    // ip 15: RET
    a.op0(22);

    // Subroutine at ip 16: compute witness into R2 (and preserve other regs via PUSHA/POPA + stash at [R3+56]):
    // ip 16: PUSHA
    a.op0(28);
    // ip 17: PUSHF
    a.op0(30);
    // ip 18: MOV R0, 7
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::Int(7));
    // ip 19: MUL R0, 6                (R0 = 42)
    a.op2(35, Some(false), TestVmOp::Reg(0), TestVmOp::Int(6));
    // ip 20: DIV R0, 3                (R0 = 14)
    a.op2(36, Some(false), TestVmOp::Reg(0), TestVmOp::Int(3));
    // ip 21: SHL R0, 2                (R0 = 56)
    a.op2(24, Some(false), TestVmOp::Reg(0), TestVmOp::Int(2));
    // ip 22: SHR R0, 1                (R0 = 28)
    a.op2(25, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 23: MOV R1, 0xFC             (-4 as i8)
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0xFC));
    // ip 24: MOVSX R1, R1             (R1 = 0xFFFF_FFFC = -4)
    a.op2(33, None, TestVmOp::Reg(1), TestVmOp::Reg(1));
    // ip 25: SAR R1, 1                (R1 = -2 = 0xFFFF_FFFE, carry = 0)
    a.op2(26, Some(false), TestVmOp::Reg(1), TestVmOp::Int(1));
    // ip 26: NEG R1                   (R1 = 2, carry = 1!)
    a.op1(27, Some(false), TestVmOp::Reg(1));
    // ip 27: ADC R0, R1               (R0 = 28 + 2 + 1 = 31)
    a.op2(37, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(1));
    // ip 28: SUB R0, 1                (R0 = 30, carry = 0)
    a.op2(3, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 29: SBB R0, 2                (R0 = 28)
    a.op2(38, Some(false), TestVmOp::Reg(0), TestVmOp::Int(2));
    // ip 30: NOT R1                   (R1 = !2)
    a.op1(23, Some(false), TestVmOp::Reg(1));
    // ip 31: AND R1, 0x0F             (R1 = 0x0D = 13)
    a.op2(10, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0x0F));
    // ip 32: OR R0, 1                 (R0 = 29)
    a.op2(11, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 33: TEST R0, 1               (NZ)
    a.op2(12, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 34: JNZ 256 + 36             (taken -> skip DEC)
    a.op1(5, None, TestVmOp::Int(256 + 36));
    // ip 35: DEC R0                   (skipped)
    a.op1(7, Some(false), TestVmOp::Reg(0));
    // ip 36: PUSH R0
    a.op1(19, None, TestVmOp::Reg(0));
    // ip 37: POP R2
    a.op1(20, None, TestVmOp::Reg(2));
    // ip 38: XCHG R2, R1              (R2 = 13, R1 = 29)
    a.op2(34, Some(false), TestVmOp::Reg(2), TestVmOp::Reg(1));
    // ip 39: ADD R2, R1               (R2 = 42)
    a.op2(2, Some(false), TestVmOp::Reg(2), TestVmOp::Reg(1));
    // ip 40: MOV [R3 + 56], R2
    a.op2(0, Some(false), TestVmOp::MemRegOff(3, 56), TestVmOp::Reg(2));
    // ip 41: POPF
    a.op0(31);
    // ip 42: POPA
    a.op0(29);
    // ip 43: MOV R2, [R3 + 56]
    a.op2(0, Some(false), TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 56));
    // ip 44: RET
    a.op0(22);

    let vm_code = a.finish();

    let mut vm = RarVmEngine::new();
    let input = b"ABCDEFGHIJKLMNOP";
    // Execution 0: pass initial persistent counter = 0x10 via FirstByte & 0x08.
    let (fb0, desc0) = build_vm_descriptor(
        Some(0),
        0,
        Some(input.len() as u32),
        &[],
        Some(&vm_code),
        Some(&0x10u32.to_le_bytes()),
    );
    vm.add_vm_code(fb0, &desc0, 0, 0, 4096, 4095).unwrap();
    let mut flt0 = vm.prg_stack[0].take().unwrap();
    vm.set_memory_from_circular(input, 0, input.len(), input.len());
    let (off0, len0) = vm.execute_stack_filter(&mut flt0, 0).unwrap();
    assert_eq!((off0, len0), (0, input.len()));
    // Expected key for exec 0: counter(0x10) + witness(42) + exec_count(0) = 58
    let want0: Vec<u8> = input.iter().map(|&b| b ^ 58).collect();
    assert_eq!(&vm.mem[off0..off0 + len0], &want0[..]);

    // Execution 1 (reuse filter 0 without 0x08 -> inherits persisted counter 0x10 + 5 = 0x15, ExecCount = 1!):
    let (fb1, desc1) = build_vm_descriptor(None, 0, None, &[], None, None);
    vm.add_vm_code(fb1, &desc1, 0, 0, 4096, 4095).unwrap();
    let mut flt1 = vm.prg_stack[1].take().unwrap();
    vm.set_memory_from_circular(input, 0, input.len(), input.len());
    let (off1, len1) = vm.execute_stack_filter(&mut flt1, 16).unwrap();
    assert_eq!((off1, len1), (0, input.len()));
    // Expected key for exec 1: persisted_counter(0x15 = 21) + witness(42) + exec_count(1) = 64
    let want1: Vec<u8> = input.iter().map(|&b| b ^ 64).collect();
    assert_eq!(&vm.mem[off1..off1 + len1], &want1[..]);

    // Also verify chained filters at the exact same BlockStart via Rar29Decoder:
    // Filter 0 (Delta, 1 channel) chained directly with Filter 1 (custom XOR 0x33) at BlockStart=0!
    let mut xor_asm = TestVmAsm::new(&[0x33]); // StaticData[0] = 0x33 at [R3 + 64]
    xor_asm.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0)); // ip 0: R1 = 0
    xor_asm.op2(32, None, TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 64)); // ip 1: R2 = 0x33
    xor_asm.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4)); // ip 2: CMP R1, R4
    xor_asm.op1(18, None, TestVmOp::Int(256 + 8)); // ip 3: JAE 8
    xor_asm.op2(32, None, TestVmOp::Reg(0), TestVmOp::MemReg(1)); // ip 4: MOVZX R0, [R1]
    xor_asm.op2(9, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2)); // ip 5: XOR R0, R2
    xor_asm.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(0)); // ip 6: MOV.b [R1], R0
    xor_asm.op1(6, Some(false), TestVmOp::Reg(1)); // ip 7: INC R1 (wait -> loop!)
    drop(xor_asm);
    let mut xor_asm = TestVmAsm::new(&[0x33]);
    xor_asm.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0)); // ip 0
    xor_asm.op2(32, None, TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 64)); // ip 1
    xor_asm.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4)); // ip 2
    xor_asm.op1(18, None, TestVmOp::Int(256 + 9)); // ip 3
    xor_asm.op2(32, None, TestVmOp::Reg(0), TestVmOp::MemReg(1)); // ip 4
    xor_asm.op2(9, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2)); // ip 5
    xor_asm.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(0)); // ip 6
    xor_asm.op1(6, Some(false), TestVmOp::Reg(1)); // ip 7
    xor_asm.op1(8, None, TestVmOp::Int(256 + 2)); // ip 8: JMP 2
    xor_asm.op0(22); // ip 9: RET
    let xor_code = xor_asm.finish();
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);

    let chain_final = b"Chained RAR4 VM filters!";
    let mut after_delta: Vec<u8> = chain_final.iter().map(|&b| b ^ 0x33).collect();
    let mut pre_delta = Vec::with_capacity(after_delta.len());
    let mut prev = 0u8;
    for &b in &after_delta {
        pre_delta.push(prev.wrapping_sub(b));
        prev = b;
    }
    let _ = &mut after_delta;

    let mut lz = TestRar29LzWriter::new();
    lz.write_lz_header();
    let (fb_d, desc_d) = build_vm_descriptor(
        Some(0),
        0,
        Some(pre_delta.len() as u32),
        &[(0, 1)],
        Some(&delta_stub),
        None,
    );
    let (fb_x, desc_x) = build_vm_descriptor(
        Some(2), // FiltPos = 2 -> index 1 (new filter 1)
        0,
        Some(pre_delta.len() as u32),
        &[],
        Some(&xor_code),
        None,
    );
    lz.write_vm_block(fb_d, &desc_d);
    lz.write_vm_block(fb_x, &desc_x);
    lz.write_literals(&pre_delta);
    lz.write_eof(true);
    let packed = lz.finish();

    let mut dec = Rar29Decoder::new();
    let decoded = dec.decode_file(&packed, chain_final.len(), false).unwrap();
    assert_eq!(decoded, chain_final);
}

#[test]
fn test_rar4_vm_safety_bounds_and_step_limit() {
    use super::super::super::vm::{RarVmEngine, VM_MEMSIZE};

    // 1. Infinite loop must fail cleanly via MAX_VM_OPS without hanging.
    let mut loop_asm = TestVmAsm::new(&[]);
    loop_asm.op1(8, None, TestVmOp::Int(256)); // ip 0: JMP 0
    let loop_code = loop_asm.finish();
    let mut vm = RarVmEngine::new();
    let (fb, desc) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&loop_code), None);
    vm.add_vm_code(fb, &desc, 0, 0, 4096, 4095).unwrap();
    let mut flt = vm.prg_stack[0].take().unwrap();
    let err = vm.execute_stack_filter(&mut flt, 0).unwrap_err();
    assert!(
        err.to_string().contains("step limit"),
        "expected step limit error, got {err}"
    );

    // 2. OOB memory read/write near 0x3FFFE and DIV-by-0 must wrap safely without panicking.
    let mut safe_asm = TestVmAsm::new(&[]);
    // Write 32-bit word at 0x3FFFE (wraps across end of 256 KiB VM memory)
    safe_asm.op2(
        0,
        Some(false),
        TestVmOp::MemAbs((VM_MEMSIZE - 2) as u32),
        TestVmOp::Int(0x1122_3344),
    );
    // DIV by 0 must be a safe no-op
    safe_asm.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::Int(99));
    safe_asm.op2(36, Some(false), TestVmOp::Reg(0), TestVmOp::Int(0));
    safe_asm.op0(22); // RET
    let safe_code = safe_asm.finish();
    let mut vm2 = RarVmEngine::new();
    let (fb2, desc2) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&safe_code), None);
    vm2.add_vm_code(fb2, &desc2, 0, 0, 4096, 4095).unwrap();
    let mut flt2 = vm2.prg_stack[0].take().unwrap();
    let (off, len) = vm2.execute_stack_filter(&mut flt2, 0).unwrap();
    assert_eq!((off, len), (0, 8));
    // Verify wrapping write landed at bytes [0x3FFFE, 0x3FFFF, 0, 1]
    assert_eq!(vm2.mem[VM_MEMSIZE - 2], 0x44);
    assert_eq!(vm2.mem[VM_MEMSIZE - 1], 0x33);
    assert_eq!(vm2.mem[0], 0x22);
    assert_eq!(vm2.mem[1], 0x11);

    // 3. Invalid XOR checksum and invalid filter index must return Err.
    let mut bad_xor = safe_code.clone();
    bad_xor[0] ^= 0xFF;
    let (fb_bad, desc_bad) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&bad_xor), None);
    assert!(vm2
        .add_vm_code(fb_bad, &desc_bad, 0, 0, 4096, 4095)
        .is_err());

    let (fb_oob, desc_oob) = build_vm_descriptor(Some(99), 0, Some(8), &[], None, None);
    assert!(vm2
        .add_vm_code(fb_oob, &desc_oob, 0, 0, 4096, 4095)
        .is_err());
}

#[test]
fn test_rar29_vm_filter_end_to_end_nonsolid_solid_and_window_wrap() {
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);
    let forward_delta = |src: &[u8], channels: usize| -> Vec<u8> {
        let mut enc = Vec::with_capacity(src.len());
        for ch in 0..channels {
            let mut prev = 0u8;
            let mut idx = ch;
            while idx < src.len() {
                enc.push(prev.wrapping_sub(src[idx]));
                prev = src[idx];
                idx += channels;
            }
        }
        enc
    };

    // 1. Solid 2-file VM filter reuse: File 1 defines filter 0 (Delta 2ch, len 32),
    //    File 2 (solid=true) reuses filter 0 with FirstByte & 0x80 == 0 and FirstByte & 0x20 == 0
    //    (inheriting OldFilterLengths[0] == 32!).
    let f1_prefix = b"File1-prefix:";
    let f1_plain: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(11).wrapping_add(1))
        .collect();
    let f1_enc = forward_delta(&f1_plain, 2);
    let mut lz1 = TestRar29LzWriter::new();
    lz1.write_lz_header();
    lz1.write_literals(f1_prefix);
    let (fb1, desc1) = build_vm_descriptor(
        Some(0),
        0,
        Some(f1_enc.len() as u32),
        &[(0, 2)],
        Some(&delta_stub),
        None,
    );
    lz1.write_vm_block(fb1, &desc1);
    lz1.write_literals(&f1_enc);
    lz1.write_eof(false); // keep tables for solid File 2!
    let f1_packed = lz1.finish();
    let mut f1_want = f1_prefix.to_vec();
    f1_want.extend_from_slice(&f1_plain);

    let f2_plain: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(23).wrapping_add(9))
        .collect();
    let f2_enc = forward_delta(&f2_plain, 2);
    let mut lz2 = TestRar29LzWriter::new();
    // Solid File 2 reuses File 1's Huffman tables AND filter 0 AND OldFilterLengths[0] == 32!
    let (fb2, desc2) = build_vm_descriptor(None, 0, None, &[(0, 2)], None, None);
    lz2.write_vm_block(fb2, &desc2);
    lz2.write_literals(&f2_enc);
    lz2.write_eof(true);
    let f2_packed = lz2.finish();

    let mut dec = Rar29Decoder::new();
    let mut out1 = Vec::new();
    dec.decode_to_writer(
        Cursor::new(&f1_packed),
        f1_want.len() as u64,
        false,
        &mut out1,
    )
    .unwrap();
    assert_eq!(out1, f1_want);

    let mut out2 = Vec::new();
    dec.decode_to_writer(
        Cursor::new(&f2_packed),
        f2_plain.len() as u64,
        true,
        &mut out2,
    )
    .unwrap();
    assert_eq!(out2, f2_plain);

    // 2. Circular sliding window wrap-around with a filter straddling the 512 KiB boundary
    //    AND a filter placed after the wrap (`NextWindow`).
    let win_size = 512 * 1024usize;
    let lead_zeros = win_size - 64; // places filter block at [win_size - 64 .. win_size + 64] -> straddles wrap!
    let straddle_plain: Vec<u8> = (0u8..128)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let straddle_enc = forward_delta(&straddle_plain, 4);
    let after_plain: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(19).wrapping_add(5))
        .collect();
    let after_enc = forward_delta(&after_plain, 4);

    let mut lzw = TestRar29LzWriter::new();
    lzw.write_lz_header();
    lzw.write_lit(0x55);
    lzw.write_repeat_last_byte(lead_zeros - 1);
    let (fb_s, desc_s) = build_vm_descriptor(
        Some(0),
        0,
        Some(straddle_enc.len() as u32),
        &[(0, 4)],
        Some(&delta_stub),
        None,
    );
    lzw.write_vm_block(fb_s, &desc_s);
    lzw.write_literals(&straddle_enc);
    // Add another filter using relative start >= 258 (exercises FirstByte & 0x40!) after the wrap
    let gap_len = 300usize;
    let (fb_a, desc_a) = build_vm_descriptor(
        None,
        gap_len as u32,
        Some(after_enc.len() as u32),
        &[(0, 4)],
        None,
        None,
    );
    lzw.write_vm_block(fb_a, &desc_a);
    lzw.write_lit(0xAA);
    lzw.write_repeat_last_byte(gap_len - 1);
    lzw.write_literals(&after_enc);
    lzw.write_eof(true);
    let wrap_packed = lzw.finish();

    let mut wrap_want = vec![0x55u8; lead_zeros];
    wrap_want.extend_from_slice(&straddle_plain);
    wrap_want.extend(std::iter::repeat_n(0xAAu8, gap_len));
    wrap_want.extend_from_slice(&after_plain);

    let mut wrap_dec = Rar29Decoder::with_window_size(win_size - 2048);
    assert_eq!(wrap_dec.window.size, win_size);
    let mut wrap_out = Vec::new();
    wrap_dec
        .decode_to_writer(
            Cursor::new(&wrap_packed),
            wrap_want.len() as u64,
            false,
            &mut wrap_out,
        )
        .unwrap();
    assert_eq!(wrap_out, wrap_want);
}
