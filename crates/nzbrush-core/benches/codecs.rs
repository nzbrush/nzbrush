//! Pass a case name to measure only that case. All rates count uncompressed bytes.
use md5::{Digest, Md5};
use nzbrush_core::{
    par2::{
        create_par2_set, load_par2_files, repair_par2_set_with_limits, verify_par2_range_fast,
        verify_par2_set, Par2FileSpec, Par2SliceChecksum,
    },
    rar::{
        aes_cbc_encrypt, compress_rar5_stream, decompress_rar4_stream, decompress_rar5_stream,
        AesCbcStreamDecryptor,
    },
    rar4_lz::compress_rar29_stream,
    yenc::{decode_yenc, encode_yenc},
};
use std::{
    fs,
    hint::black_box,
    io::{Seek, SeekFrom, Write},
    time::Instant,
};

fn measure(name: &str, bytes: usize, f: impl Fn(), selected: &str) {
    if !selected.is_empty() && selected != name {
        return;
    }
    f();
    let start = Instant::now();
    let mut iterations = 0;
    while start.elapsed().as_millis() < 180 {
        f();
        iterations += 1;
    }
    println!(
        "{name} {:.2} MiB/s",
        bytes as f64 * iterations as f64 / start.elapsed().as_secs_f64() / 1048576.0
    );
}

fn main() {
    let selected = std::env::args()
        .skip(1)
        .find(|s| !s.starts_with('-'))
        .unwrap_or_default();
    let mut seed = 0x1a7126u32;
    let data: Vec<_> = (0..512 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    let yenc = encode_yenc(&data, "sample", 128, None);
    assert_eq!(decode_yenc(&yenc).unwrap().data, data);
    measure(
        "yenc",
        data.len(),
        || {
            black_box(decode_yenc(black_box(&yenc)).unwrap());
        },
        &selected,
    );
    for n in [16, 32] {
        let key = vec![0x25; n];
        let iv = [0x91; 16];
        let cipher = aes_cbc_encrypt(&key, &iv, &data);
        let decrypt = || {
            let mut out = Vec::with_capacity(data.len());
            let mut stream = AesCbcStreamDecryptor::new(&key, &iv);
            for part in black_box(&cipher).chunks(65535) {
                stream.decrypt_into(part, &mut out);
            }
            out
        };
        assert_eq!(decrypt(), data);
        measure(
            if n == 16 { "aes128" } else { "aes256" },
            data.len(),
            || {
                black_box(decrypt());
            },
            &selected,
        );
    }
    let slice = 16384;
    let checksums = data
        .chunks_exact(slice)
        .map(|s| Par2SliceChecksum {
            md5: Md5::digest(s).into(),
            crc32: crc32fast::hash(s),
        })
        .collect();
    let spec = Par2FileSpec {
        set_id: [0; 16],
        file_id: [0; 16],
        length: data.len() as u64,
        slice_size: slice as u64,
        checksums,
    };
    let verify = || verify_par2_range_fast(&spec, 0, black_box(&data), spec.length, None, true);
    let checked = verify();
    assert_eq!(checked.len(), spec.checksums.len());
    assert!(checked.iter().all(|s| s.1));
    measure(
        "par2-md5-crc",
        data.len(),
        || {
            black_box(verify());
        },
        &selected,
    );
    if selected.is_empty() || selected == "par2-repair" {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("payload.bin");
        fs::write(&input, &data).unwrap();
        let paths = create_par2_set(
            std::slice::from_ref(&input),
            dir.path(),
            "sample",
            slice as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&paths).unwrap();
        let set = sets.values().next().unwrap();
        let damage = || {
            let mut file = fs::OpenOptions::new().write(true).open(&input).unwrap();
            for i in [0, 7, 19, 30] {
                let k = i * slice + 5;
                file.seek(SeekFrom::Start(k as u64)).unwrap();
                file.write_all(&[data[k] ^ 255]).unwrap();
            }
        };
        damage();
        let report = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(report.missing_or_damaged_slices, 4);
        let repair = || {
            damage();
            let fixed = repair_par2_set_with_limits(set, dir.path(), &report, true, 1, 16).unwrap();
            assert!(fixed.verified_after_repair);
            assert_eq!(fixed.repaired_slices, 4);
        };
        // Rate uses the complete protected file size, including the surviving slices read.
        measure("par2-repair", data.len(), repair, &selected);
        assert_eq!(fs::read(&input).unwrap(), data);
    }

    for rar5 in [false, true] {
        let encoded = if rar5 {
            compress_rar5_stream(&data)
        } else {
            compress_rar29_stream(&data)
        };
        let decode = || {
            if rar5 {
                decompress_rar5_stream(black_box(&encoded), data.len())
            } else {
                decompress_rar4_stream(black_box(&encoded), data.len())
            }
        };
        assert_eq!(decode().unwrap(), data);
        measure(
            if rar5 { "rar5" } else { "rar4" },
            data.len(),
            || {
                black_box(decode().unwrap());
            },
            &selected,
        );
    }
}
