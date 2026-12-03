use nzbrush_core::nzb::parse_nzb;
use nzbrush_core::storage::{FileAssembler, StorageMetrics};
use nzbrush_core::yenc::{decode_yenc, encode_yenc};
use nzbrush_nntp::protocol::{dot_stuff_body, NntpStreamReader};
use proptest::prelude::*;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tempfile::tempdir;
use tokio::io::AsyncRead;

struct ArbitraryChunkReader {
    data: Vec<u8>,
    pos: usize,
    chunk_sizes: Vec<usize>,
    step: usize,
}

impl AsyncRead for ArbitraryChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let sz = self.chunk_sizes[self.step % self.chunk_sizes.len()].max(1);
        self.step += 1;
        let take = (self.data.len() - self.pos).min(sz).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Property test: yEnc encode -> NNTP dot-stuff -> arbitrary TCP chunk splits -> dot-unstuff -> yEnc decode
    /// ALWAYS reproduces exact original bytes for any binary payload and chunking pattern!
    #[test]
    fn prop_arbitrary_tcp_chunking_and_yenc_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 1..2048),
        chunk_sizes in prop::collection::vec(1usize..64, 1..32),
        line_len in 16usize..200,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let encoded = encode_yenc(&payload, "prop.bin", line_len, None);
        let wire = dot_stuff_body(&encoded);

        let decoded_body = rt.block_on(async {
            let mut reader = ArbitraryChunkReader {
                data: wire,
                pos: 0,
                chunk_sizes,
                step: 0,
            };
            let mut sr = NntpStreamReader::new();
            sr.read_multiline_body(&mut reader).await.unwrap()
        });

        let frame = decode_yenc(&decoded_body).unwrap();
        prop_assert_eq!(frame.data, payload);
    }

    /// Property test: arbitrary valid segment splits, arbitrary arrival orderings, and duplicate deliveries
    /// ALWAYS assemble bit-identical output in both Direct Write and Sequential modes!
    #[test]
    fn prop_arbitrary_segment_splits_ordering_and_duplicates(
        payload in prop::collection::vec(any::<u8>(), 16..4096),
        split_points in prop::collection::vec(1usize..4095, 1..8),
        order_seed in any::<u64>(),
        dup_idx in 0usize..16,
        direct_write in any::<bool>(),
    ) {
        let len = payload.len();
        let mut cuts: Vec<usize> = split_points
            .into_iter()
            .map(|p| p % len)
            .filter(|&p| p > 0 && p < len)
            .collect();
        cuts.sort_unstable();
        cuts.dedup();

        let mut ranges = Vec::new();
        let mut start = 0usize;
        for c in cuts {
            ranges.push((start, c));
            start = c;
        }
        ranges.push((start, len));

        let total = len as u64;
        let file_crc = crc32fast::hash(&payload);
        let n_parts = ranges.len() as u32;

        // Encode each segment and shuffle arrival order deterministically
        let mut frames: Vec<(u32, Vec<u8>)> = ranges
            .iter()
            .enumerate()
            .map(|(i, &(s, e))| {
                let pnum = (i + 1) as u32;
                let fc = if pnum == n_parts { Some(file_crc) } else { None };
                let y = encode_yenc(
                    &payload[s..e],
                    "split.bin",
                    128,
                    Some((pnum, n_parts, (s + 1) as u64, e as u64, total, fc)),
                );
                (pnum, y)
            })
            .collect();

        // Deterministic Fisher-Yates permutation using order_seed
        let mut rng = order_seed.wrapping_add(1);
        for i in (1..frames.len()).rev() {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = (rng as usize) % (i + 1);
            frames.swap(i, j);
        }
        // Duplicate one frame to test idempotency
        let dup = frames[dup_idx % frames.len()].clone();
        frames.push(dup);

        let dir = tempdir().unwrap();
        let out_path = dir.path().join("assembled.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(out_path.clone(), direct_write, 512, metrics);

        for (seg_num, ybytes) in frames {
            let f = decode_yenc(&ybytes).unwrap();
            asm.write_segment(
                seg_num,
                f.offset,
                f.data,
                f.actual_crc32,
                f.total_size,
                f.declared_file_crc32,
            )
            .unwrap();
        }
        let fin = asm.finalize().unwrap();
        prop_assert_eq!(fin.total_size, total);
        prop_assert_eq!(std::fs::read(&out_path).unwrap(), payload);
    }

    /// Structured mutation fuzzing: arbitrary mutated inputs to `parse_nzb` and `decode_yenc`
    /// MUST NEVER panic and must finish cleanly with bounded resources!
    #[test]
    fn fuzz_nzb_and_yenc_never_panic(raw in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_nzb(&raw, false);
        let _ = parse_nzb(&raw, true);
        let _ = decode_yenc(&raw);
    }
}

#[test]
fn regression_corpus_minimal_error_samples() {
    // Minimal corpus of malformed inputs that must return Err cleanly without panicking
    let bad_nzbs: &[&[u8]] = &[
        b"",
        b"<nzb>",
        b"<nzb><file></file></nzb>",
        b"<nzb><file subject=\"a\"><segments><segment number=\"0\" bytes=\"10\"></segment></segments></file></nzb>",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><nzb><file subject=\"\xff\xfe\"><segments><segment bytes=\"1\" number=\"1\">a@b</segment></segments></file></nzb>",
    ];
    for sample in bad_nzbs {
        assert!(parse_nzb(sample, false).is_err());
    }

    let bad_yencs: &[&[u8]] = &[
        b"",
        b"=ybegin size=10 name=a\r\n",
        b"=ybegin part=1 size=10 name=a\r\n=ypart begin=5 end=3\r\n=yend size=0\r\n",
        b"=ybegin line=128 size=1 name=a\r\n=\r\n=yend size=1\r\n",
        b"=ybegin part=1 size=10 name=a\r\n=ypart begin=1 end=20\r\n=yend size=20\r\n",
    ];
    for sample in bad_yencs {
        assert!(decode_yenc(sample).is_err());
    }
}
