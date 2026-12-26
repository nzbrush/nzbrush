use super::reader::{find_lf_dot, find_lf_dot_scalar};
use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncRead;

/// Reader that yields at most `chunk_size` bytes per poll to test arbitrary TCP framing.
struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> AsyncRead for ChunkedReader<'a> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let take = (self.data.len() - self.pos)
            .min(self.chunk_size)
            .min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn test_dot_unstuffing_and_1byte_chunking() {
    let raw_payload =
        b"=ybegin line=128 size=5 name=a.bin\r\n.leadingdot\r\n..twodots\r\n=yend size=5\r\n";
    let stuffed = dot_stuff_body(raw_payload);
    let mut wire = b"222 0 <id@test>\r\n".to_vec();
    wire.extend_from_slice(&stuffed);

    for chunk_sz in [1, 2, 3, 5, 17, 1024] {
        let mut r = ChunkedReader {
            data: &wire,
            pos: 0,
            chunk_size: chunk_sz,
        };
        let mut sr = NntpStreamReader::new();
        let st = sr.read_status(&mut r).await.unwrap();
        assert_eq!(st.code, 222);
        let body = sr.read_multiline_body(&mut r).await.unwrap();
        assert_eq!(body, raw_payload);
    }
}

#[tokio::test]
async fn test_truncated_body_fails_cleanly() {
    let wire = b"222 0 <id@test>\r\nline1\r\npartial_without_terminator";
    let mut r = ChunkedReader {
        data: wire,
        pos: 0,
        chunk_size: 3,
    };
    let mut sr = NntpStreamReader::new();
    let st = sr.read_status(&mut r).await.unwrap();
    assert_eq!(st.code, 222);
    let err = sr.read_multiline_body(&mut r).await.unwrap_err();
    assert!(matches!(err, NntpError::ConnectionClosed));
}

#[test]
fn pipeline_refusal_requires_explicit_evidence() {
    for msg in [
        "500 Pipelining not supported",
        "502 Pipelining disabled",
        "502 Pipelining rejected",
        "502 Pipelining denied",
        "400 No pipelining",
        "503 Pipelined commands not allowed",
    ] {
        assert!(
            StatusLine::parse(msg.as_bytes())
                .unwrap()
                .classify_error()
                .is_pipeline_refusal(),
            "{msg}"
        );
    }
    for msg in [
        "430 Missing",
        "502 Too many connections",
        "502 Download quota exceeded",
        "481 Authentication failed",
        "503 Server busy",
        "500 Unknown command",
        "400 idle timeout",
    ] {
        assert!(!StatusLine::parse(msg.as_bytes())
            .unwrap()
            .classify_error()
            .is_pipeline_refusal());
    }
}

#[test]
fn test_status_classification_503_502_451_482() {
    let s503 = StatusLine::parse(b"503 Server busy")
        .unwrap()
        .classify_error();
    assert!(matches!(s503, NntpError::ServiceUnavailable(_)));
    assert!(s503.is_transient_reconnectable());
    assert!(s503.breaks_connection());

    for msg in [
        b"502 Service temporarily unavailable".as_slice(),
        b"502 Server busy".as_slice(),
        b"502".as_slice(),
    ] {
        let err = StatusLine::parse(msg).unwrap().classify_error();
        assert!(
            matches!(err, NntpError::ServiceUnavailable(_)),
            "expected ServiceUnavailable for {:?}, got {:?}",
            String::from_utf8_lossy(msg),
            err
        );
        assert!(err.is_transient_reconnectable());
        assert!(err.breaks_connection());
    }

    for msg in [
        b"502 max number of simultaneous IP addresses reached: 2".as_slice(),
        b"502 Too many connections".as_slice(),
        b"502 Connection limit reached".as_slice(),
        b"502 Maximum simultaneous connections exceeded".as_slice(),
        b"400 Too many connections".as_slice(),
        b"481 Too many connections".as_slice(),
        b"482 Too many connections from your IP".as_slice(),
        b"502 You have reached the max number of IP's allowed".as_slice(),
        b"502 Too many users logged in".as_slice(),
        b"502 Too many sessions for this account".as_slice(),
        b"502 Too many connections from this IP; idle connections are closed after 60s".as_slice(),
        b"502 Connection limit reached (idle timeout 300s)".as_slice(),
        b"502 Concurrent session limit reached".as_slice(),
        b"502 Max connections reached".as_slice(),
        b"481 Connection limit exceeded".as_slice(),
        b"482 Too many connections for your account".as_slice(),
        b"502 Too many IPs in use".as_slice(),
        b"502 IP address limit exceeded".as_slice(),
        b"400 Too many connections".as_slice(),
        b"502 Maximum number of connections exceeded for user, password ok".as_slice(),
    ] {
        let sl = StatusLine::parse(msg).unwrap();
        let err = sl.classify_error();
        assert!(
            matches!(err, NntpError::ConnectionLimit(_)),
            "expected ConnectionLimit for {:?}, got {:?}",
            String::from_utf8_lossy(msg),
            err
        );
        assert!(err.is_connection_limit());
        assert!(err.breaks_connection());
        assert!(!err.is_transient_reconnectable());

        let auth_err = sl.classify_auth_error();
        assert!(
            matches!(auth_err, NntpError::ConnectionLimit(_)),
            "expected ConnectionLimit during AUTHINFO for {:?}, got {:?}",
            String::from_utf8_lossy(msg),
            auth_err
        );
    }

    // Temporary auth-backend outages must classify as provider-level TemporaryAuthUnavailable
    // (coordinated backoff + recoverable timed pause, never per-segment ServiceUnavailable retry).
    for msg in [
        b"481 Authentication temporarily unavailable, try again later".as_slice(),
        b"502 Authentication server unavailable, please retry".as_slice(),
    ] {
        let sl = StatusLine::parse(msg).unwrap();
        let err = sl.classify_error();
        assert!(
            matches!(err, NntpError::TemporaryAuthUnavailable(_)),
            "expected TemporaryAuthUnavailable for {:?}, got {:?}",
            String::from_utf8_lossy(msg),
            err
        );
        assert!(err.is_temporary_provider_backoff());
        assert!(!err.is_connection_limit());
        assert!(!err.is_transient_reconnectable());
        assert!(err.breaks_connection());
        let auth_err = sl.classify_auth_error();
        assert!(
            matches!(auth_err, NntpError::TemporaryAuthUnavailable(_)),
            "expected TemporaryAuthUnavailable during AUTHINFO for {:?}, got {:?}",
            String::from_utf8_lossy(msg),
            auth_err
        );
    }

    // Permanent suspension, login lockout, bad passwords with "try again", session quotas,
    // and idle disconnects must NOT be misclassified as ConnectionLimit or TemporaryAuthUnavailable.
    for msg in [
        b"502 Account suspended for account sharing".as_slice(),
        b"502 Too many failed login attempts from this connection".as_slice(),
        b"481 Authentication failed, please try again".as_slice(),
        b"481 Invalid username or password, please try again".as_slice(),
        b"502 Login incorrect, try again".as_slice(),
        b"502 Account temporarily locked, try again in 30 minutes".as_slice(),
    ] {
        let sl = StatusLine::parse(msg).unwrap();
        assert!(
            matches!(sl.classify_error(), NntpError::AuthFailed(_)),
            "expected AuthFailed for {:?}",
            String::from_utf8_lossy(msg)
        );
        assert!(
            matches!(sl.classify_auth_error(), NntpError::AuthFailed(_)),
            "expected AuthFailed during AUTHINFO for {:?}",
            String::from_utf8_lossy(msg)
        );
    }
    for msg in [
        b"502 Download limit reached for this session".as_slice(),
        b"502 Session data quota exceeded".as_slice(),
    ] {
        let sl = StatusLine::parse(msg).unwrap();
        assert!(
            matches!(sl.classify_error(), NntpError::QuotaExceeded(_)),
            "expected QuotaExceeded for {:?}",
            String::from_utf8_lossy(msg)
        );
        assert!(
            matches!(sl.classify_auth_error(), NntpError::QuotaExceeded(_)),
            "expected QuotaExceeded during AUTHINFO for {:?}",
            String::from_utf8_lossy(msg)
        );
    }
    let idle_400 = StatusLine::parse(b"400 Connection closed: max idle time exceeded")
        .unwrap()
        .classify_error();
    assert!(matches!(idle_400, NntpError::ConnectionClosed));
    assert!(idle_400.is_transient_reconnectable());

    for msg in [
        b"502 Authentication failed".as_slice(),
        b"502 Access denied".as_slice(),
        b"502 Invalid password".as_slice(),
        b"502 User account rejected".as_slice(),
    ] {
        let err = StatusLine::parse(msg).unwrap().classify_error();
        assert!(matches!(err, NntpError::AuthFailed(_)));
        assert!(!err.is_transient_reconnectable());
        assert!(err.breaks_connection());
    }

    for msg in [
        b"502 Download quota limit exceeded".as_slice(),
        b"502 Bandwidth exceeded".as_slice(),
    ] {
        let err = StatusLine::parse(msg).unwrap().classify_error();
        assert!(matches!(err, NntpError::QuotaExceeded(_)));
        assert!(!err.is_transient_reconnectable());
        assert!(err.breaks_connection());
    }

    // During AUTHINFO, generic 502 must still classify as AuthFailed
    let auth_502 = StatusLine::parse(b"502 Generic error")
        .unwrap()
        .classify_auth_error();
    assert!(matches!(auth_502, NntpError::AuthFailed(_)));
    assert!(!auth_502.is_transient_reconnectable());

    // 451 is a non-transient protocol error and breaks the connection so unread wire bytes
    // can never desynchronize subsequent pipelined or idle-pooled commands.
    let s451 = StatusLine::parse(b"451 Internal server error")
        .unwrap()
        .classify_error();
    assert!(matches!(s451, NntpError::Protocol(_)));
    assert!(!s451.is_transient_reconnectable());
    assert!(s451.breaks_connection());
    assert!(!s451.is_no_such_group());

    let s411 = StatusLine::parse(b"411 No such newsgroup")
        .unwrap()
        .classify_error();
    assert!(s411.is_no_such_group());
    assert!(s411.breaks_connection());

    // 481/482 are non-transient auth errors
    let s482 = StatusLine::parse(b"482 Out of sequence")
        .unwrap()
        .classify_error();
    assert!(matches!(s482, NntpError::AuthFailed(_)));
    assert!(!s482.is_transient_reconnectable());

    // CorruptPayload keeps the connection healthy and is non-transient / non-backoff
    let corrupt = NntpError::CorruptPayload("missing =ybegin".into());
    assert!(!corrupt.is_transient_reconnectable());
    assert!(!corrupt.is_connection_limit());
    assert!(!corrupt.is_temporary_provider_backoff());
    assert!(!corrupt.breaks_connection());
}

#[tokio::test]
async fn test_multiline_edge_cases_and_buffer_boundaries() {
    // 1. Empty body with CRLF and bare-LF terminators
    for wire in [b".\r\n".as_slice(), b".\n".as_slice()] {
        for chunk_sz in [1, 2, 3, 16] {
            let mut r = ChunkedReader {
                data: wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::with_capacity(64);
            let body = sr.read_multiline_body(&mut r).await.unwrap();
            assert!(body.is_empty());
        }
    }

    // 2. Leading dot-stuffing on line 1, single-dot line, multi-dot line, bare LF fallback
    let cases: &[(&[u8], &[u8])] = &[
        (b"..first\r\n.\r\n", b".first\r\n"),
        (b"...twodots\r\n.\r\n", b"..twodots\r\n"),
        (b"..\r\n.\r\n", b".\r\n"),
        (b"line1\n..dot\n.\n", b"line1\n.dot\n"),
        (b"\r\n..afterblank\r\n.\r\n", b"\r\n.afterblank\r\n"),
    ];
    for &(wire, expected) in cases {
        for chunk_sz in [1, 2, 3, 5, 64] {
            let mut r = ChunkedReader {
                data: wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::with_capacity(64);
            let body = sr.read_multiline_body(&mut r).await.unwrap();
            assert_eq!(body, expected, "chunk_sz={chunk_sz}");
        }
    }

    // 3. Back-to-back pipelined responses + large body crossing 256 KiB buffer boundary with dots
    let mut big_raw = vec![b'A'; DEFAULT_READ_BUF_CAPACITY - 10];
    big_raw.extend_from_slice(b"\r\n.boundary_dot_line\r\n");
    big_raw.extend_from_slice(&vec![b'B'; 4096]);
    big_raw.extend_from_slice(b"\r\n");

    let small_raw = b".line1_second_article\r\nend\r\n";

    let mut wire = b"222 0 <big@test>\r\n".to_vec();
    wire.extend_from_slice(&dot_stuff_body(&big_raw));
    wire.extend_from_slice(b"222 0 <small@test>\r\n");
    wire.extend_from_slice(&dot_stuff_body(small_raw));

    for chunk_sz in [7, 1024, DEFAULT_READ_BUF_CAPACITY] {
        let mut r = ChunkedReader {
            data: &wire,
            pos: 0,
            chunk_size: chunk_sz,
        };
        let mut sr = NntpStreamReader::new();

        let st1 = sr.read_status(&mut r).await.unwrap();
        assert_eq!(st1.code, 222);
        let b1 = sr
            .read_multiline_body_with_hint(&mut r, big_raw.len())
            .await
            .unwrap();
        assert_eq!(b1, big_raw);

        let st2 = sr.read_status(&mut r).await.unwrap();
        assert_eq!(st2.code, 222);
        let b2 = sr.read_multiline_body(&mut r).await.unwrap();
        assert_eq!(b2, small_raw);
        assert_eq!(sr.bytes_consumed() as usize, wire.len());
    }
}

#[test]
fn test_find_lf_dot_matches_scalar_all_offsets_and_patterns() {
    // Empty and 1-byte buffers
    assert_eq!(find_lf_dot(b""), None);
    assert_eq!(find_lf_dot(b"."), None);
    assert_eq!(find_lf_dot(b"\n"), None);
    assert_eq!(find_lf_dot(b"\n."), Some(1));
    assert_eq!(find_lf_dot(b".\n"), None);

    // Single `\n.` placed at every possible index across 0..160 bytes (covers scalar,
    // 16-byte tail, 32-byte unrolled, and every unaligned subslice offset).
    for total_len in 2..=130 {
        let mut base = vec![b'X'; total_len];
        // Sprinkle decoys: dots not preceded by LF and LFs not followed by dot.
        for idx in (0..total_len).step_by(7) {
            base[idx] = b'.';
        }
        for idx in (3..total_len).step_by(11) {
            if idx + 1 < total_len && base[idx + 1] != b'.' {
                base[idx] = b'\n';
            }
        }
        assert_eq!(
            find_lf_dot(&base),
            find_lf_dot_scalar(&base),
            "decoy mismatch len={total_len}"
        );

        for target in 1..total_len {
            let mut buf = vec![b'A'; total_len];
            // Fill with dense dots before target (no LF before them)
            for b in buf[..target - 1].iter_mut().step_by(3) {
                *b = b'.';
            }
            buf[target - 1] = b'\n';
            buf[target] = b'.';
            // Also place a second `\n.` later if room, to ensure earliest match wins
            if target + 19 < total_len {
                buf[target + 18] = b'\n';
                buf[target + 19] = b'.';
            }
            assert_eq!(
                find_lf_dot(&buf),
                Some(target),
                "len={total_len} target={target}"
            );
            assert_eq!(find_lf_dot(&buf), find_lf_dot_scalar(&buf));
        }
    }

    // Unaligned subslice views into a larger buffer (tests every pointer alignment mod 32)
    let mut big = vec![b'.'; 256];
    big[127] = b'\n';
    big[128] = b'.';
    big[200] = b'\n';
    big[201] = b'.';
    for start in 0..=130 {
        for end in (start..=256).step_by(13) {
            let slice = &big[start..end];
            assert_eq!(
                find_lf_dot(slice),
                find_lf_dot_scalar(slice),
                "subslice [{start}..{end}]"
            );
        }
    }
}

#[tokio::test]
async fn test_read_multiline_yenc_pipelined_1byte_and_corrupt_recovery() {
    let payload1: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let raw1 = nzbrush_core::yenc::encode_yenc(
        &payload1,
        "part1.bin",
        128,
        Some((
            1,
            2,
            1,
            payload1.len() as u64,
            payload1.len() as u64 * 2,
            None,
        )),
    );
    let corrupt_raw = b"not a valid yenc article\r\n..leading dot line\r\n";
    let mut overlong_yend =
        b"=ybegin line=128 size=4 name=bad.bin\r\nabcd\r\n=yend size=4 ".to_vec();
    overlong_yend.resize(overlong_yend.len() + 65 * 1024, b' ');
    overlong_yend.extend_from_slice(b"crc32=ffffffff\r\n");
    let payload2: Vec<u8> = (0..512usize).map(|i| (i ^ 0xA5) as u8).collect();
    let raw2 = nzbrush_core::yenc::encode_yenc(&payload2, "part2.bin", 64, None);

    let mut wire = Vec::new();
    wire.extend_from_slice(b"222 0 <p1@test>\r\n");
    wire.extend_from_slice(&dot_stuff_body(&raw1));
    wire.extend_from_slice(b"222 0 <bad@test>\r\n");
    wire.extend_from_slice(&dot_stuff_body(corrupt_raw));
    wire.extend_from_slice(b"222 0 <overlong@test>\r\n");
    wire.extend_from_slice(&dot_stuff_body(&overlong_yend));
    wire.extend_from_slice(b"222 0 <p2@test>\r\n");
    wire.extend_from_slice(&dot_stuff_body(&raw2));

    for chunk_sz in [1, 7, 64, 4096, DEFAULT_READ_BUF_CAPACITY] {
        let mut r = ChunkedReader {
            data: &wire,
            pos: 0,
            chunk_size: chunk_sz,
        };
        let mut sr = NntpStreamReader::new();

        assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
        let (len1, frame1) = sr
            .read_multiline_yenc_with_hint(&mut r, payload1.len())
            .await
            .unwrap();
        assert_eq!(len1, raw1.len());
        let frame1 = frame1.unwrap();
        assert_eq!(frame1.data, payload1);

        assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
        let (len_bad, frame_bad) = sr.read_multiline_yenc_with_hint(&mut r, 0).await.unwrap();
        assert_eq!(len_bad, corrupt_raw.len());
        assert!(frame_bad.is_err());

        // Overlong `=yend ` must fail yEnc without desynchronizing the NNTP connection.
        assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
        let (len_ov, frame_ov) = sr.read_multiline_yenc_with_hint(&mut r, 4).await.unwrap();
        assert_eq!(len_ov, overlong_yend.len());
        assert!(frame_ov.is_err());

        // Connection stream must still be perfectly synchronized for the next pipelined article!
        assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
        let (len2, frame2) = sr
            .read_multiline_yenc_with_hint(&mut r, payload2.len())
            .await
            .unwrap();
        assert_eq!(len2, raw2.len());
        assert_eq!(frame2.unwrap().data, payload2);
        assert_eq!(sr.bytes_consumed() as usize, wire.len());
    }
}

#[test]
fn test_status_line_parse_non_utf8_and_separator_validation_never_panics() {
    for bad in [
        b"".as_slice(),
        b"\r\n".as_slice(),
        b"\x80\r\n".as_slice(),
        b"2\x80\r\n".as_slice(),
        b"20\xff\r\n".as_slice(),
        b"2\x80\x80\r\n".as_slice(),
        b"\xff\xfe\xfd\r\n".as_slice(),
        b"\x16\x03\x01\x00\r\n".as_slice(),
        b"200x\r\n".as_slice(),
        b"200-multiline\r\n".as_slice(),
        b"20a Ready\r\n".as_slice(),
    ] {
        let err = StatusLine::parse(bad).expect_err("malformed or non-UTF8 status must error");
        assert!(matches!(err, NntpError::Protocol(_)));
        assert!(err.breaks_connection());
    }

    let tab_sep = StatusLine::parse(b"200\tPosting allowed\r\n").unwrap();
    assert_eq!(tab_sep.code, 200);
    assert_eq!(tab_sep.message, "Posting allowed");

    let bare_code = StatusLine::parse(b"201\r\n").unwrap();
    assert_eq!(bare_code.code, 201);
    assert_eq!(bare_code.message, "");

    let non_utf8_msg = StatusLine::parse(b"200 Welcome \xff\xfe server\r\n").unwrap();
    assert_eq!(non_utf8_msg.code, 200);
    assert!(non_utf8_msg.message.starts_with("Welcome "));
    assert!(non_utf8_msg.message.ends_with(" server"));
}

#[tokio::test]
async fn test_read_status_code_zero_alloc_fast_path_and_fast_status_fallback() {
    let wire = concat!(
        "200 Ready\r\n",
        "222 0 <seg1@example.test>\r\n",
        "430 No such article\n",
        "223\t0 <stat@example.test>\r\n",
        "201\r\n",
        "502 Too many connections from your IP\r\n",
    )
    .as_bytes();

    for chunk_sz in [1, 2, 5, 64] {
        let mut r = ChunkedReader {
            data: wire,
            pos: 0,
            chunk_size: chunk_sz,
        };
        let mut sr = NntpStreamReader::with_capacity(64);
        assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 200);
        assert_eq!(
            sr.read_fast_status(&mut r, &[222, 430])
                .await
                .unwrap()
                .unwrap(),
            222
        );
        assert_eq!(
            sr.read_fast_status(&mut r, &[222, 430])
                .await
                .unwrap()
                .unwrap(),
            430
        );
        assert_eq!(
            sr.read_fast_status(&mut r, &[223, 430])
                .await
                .unwrap()
                .unwrap(),
            223
        );
        assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 201);

        let unexpected = sr
            .read_fast_status(&mut r, &[222, 430])
            .await
            .unwrap()
            .expect_err("502 must fall back to full StatusLine");
        assert_eq!(unexpected.code, 502);
        assert!(matches!(
            unexpected.classify_error(),
            NntpError::ConnectionLimit(_)
        ));
        assert_eq!(sr.bytes_consumed() as usize, wire.len());
    }

    for bad in [
        b"20x Bad\r\n".as_slice(),
        b"22\r\n".as_slice(),
        b"222-cont\r\n".as_slice(),
    ] {
        let mut r = ChunkedReader {
            data: bad,
            pos: 0,
            chunk_size: 2,
        };
        let mut sr = NntpStreamReader::with_capacity(64);
        assert!(matches!(
            sr.read_status_code(&mut r).await,
            Err(NntpError::Protocol(_))
        ));
    }
}

#[tokio::test]
async fn test_fill_more_compaction_threshold_skips_small_prefix_memmove() {
    // Build a stream where the first read fills 480 KiB (`buf.len() - filled = 32 KiB < 64 KiB`):
    // - Reading a 40-byte `222` status line advances `pos = 40 < 64 KiB`.
    // - Triggering `fill_more` to complete a trailing line MUST NOT memmove 480 KiB when `pos < 64 KiB`!
    let status = b"222 0 <compact-check-0001@example>\r\n"; // 36 bytes
    let first_chunk_pad = 480 * 1024 - status.len();
    let mut first_chunk = status.to_vec();
    // Fill with body lines + terminator + partial next status line (without `\n`) so `read_status_code`
    // calls `fill_more` with `pos` small or `pos >= 64 KiB`.
    let small_body = b"short-body-line\r\n.\r\n"; // 20 bytes -> pos becomes 56 (< 64 KiB)
    first_chunk.extend_from_slice(small_body);
    let pad_after_small = first_chunk_pad - small_body.len();
    // No `\n` in `pad_after_small`: simulates a long status message split across two reads.
    first_chunk.extend_from_slice(b"222 ");
    first_chunk.resize(status.len() + small_body.len() + 4 + (32 * 1024), b'X');
    // Make total `first_chunk` 480 KiB? Wait: MAX_LINE_BYTES is 64 KiB, so keep the split line <= 40 KiB
    // while pre-positioning `filled = 480 KiB` via a large body first, OR test both cases cleanly!
    drop(first_chunk);
    let _ = pad_after_small;

    struct ScriptedReads(Vec<Vec<u8>>);
    impl AsyncRead for ScriptedReads {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.0.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let next = &mut self.0[0];
            let take = next.len().min(buf.remaining());
            buf.put_slice(&next[..take]);
            next.drain(..take);
            if next.is_empty() {
                self.0.remove(0);
            }
            Poll::Ready(Ok(()))
        }
    }

    // Case A: `pos = 36` (< 64 KiB) while `filled = 480 KiB` (`free = 32 KiB < 64 KiB`) ->
    // Actually in a 512 KiB reader, if read #1 yields 36-byte status + 480 KiB - 36 bytes?
    // Wait: MAX_LINE_BYTES is 64 KiB, so to have `filled = 480 KiB` and `pos = 36` when `fill_more`
    // runs, use a 96 KiB reader (`buf.len() = 96 KiB`, `free = 32 KiB < 64 KiB`):
    // Read #1 yields `36` bytes (`222 ...\r\n`) + `64 KiB - 36` bytes (`65,500` bytes < MAX_LINE_BYTES, no `\n` yet) = `64 KiB` total (`filled = 64 KiB`, `buf.len() - filled = 32 KiB < 64 KiB`).
    // 1) `read_status_code` consumes the 36-byte status -> `pos = 36` (< 64 KiB).
    // 2) Next `read_line` sees `65,500` bytes without `\n`, calls `fill_more`:
    //    Since `pos = 36 < 64 KiB` and `filled (64 KiB) < buf.len() (96 KiB)`, `fill_more` MUST NOT
    //    memmove-compact (`pos` remains 36 during fill, then advances to `36 + 65,502` or resets to 0 on exact drain)!
    let mut chunk1 = status.to_vec();
    chunk1.extend(std::iter::repeat_n(b'A', 64 * 1024 - status.len())); // total 64 KiB
    let chunk2 = b"\r\ntrailing\r\n".to_vec(); // leaves "trailing\r\n" unread so `pos != filled`!
    let mut reader_a = ScriptedReads(vec![chunk1, chunk2]);
    let mut sr_a = NntpStreamReader::with_capacity(96 * 1024);
    assert_eq!(sr_a.buffer_capacity(), 96 * 1024);
    assert_eq!(sr_a.read_status_code(&mut reader_a).await.unwrap(), 222);
    assert_eq!(sr_a.buffer_pos(), status.len());
    let line_a = sr_a.read_line(&mut reader_a).await.unwrap();
    assert_eq!(line_a.len(), 64 * 1024 - status.len());
    // If `fill_more` had compacted before reading `chunk2`, `pos` before consuming `line_a`
    // would have been reset to 0 and after consuming `line_a` (`65500 + 2` bytes) `pos` would be `65502`;
    // WITHOUT compaction, `pos` advanced to `36 + 65502 = 65538`!
    assert_eq!(
        sr_a.buffer_pos(),
        64 * 1024 + 2,
        "fill_more must NOT memmove-compact when pos (36) < 64 KiB and free tail space exists"
    );
    assert_eq!(sr_a.read_line(&mut reader_a).await.unwrap(), b"trailing");

    // Case B: Once `pos >= 64 KiB` AND `buf.len() - filled < 64 KiB`, `fill_more` MUST compact to `pos = 0`.
    let mut big_chunk1 = vec![b'B'; 64 * 1024];
    big_chunk1.extend_from_slice(b"\r\n222 partial"); // total 64 KiB + 13 bytes -> free < 64 KiB
    let big_chunk2 = b" ok\r\nrest".to_vec();
    let mut reader_b = ScriptedReads(vec![big_chunk1, big_chunk2]);
    let mut sr_b = NntpStreamReader::with_capacity(96 * 1024);
    let first_big = sr_b.read_line(&mut reader_b).await.unwrap();
    assert_eq!(first_big.len(), 64 * 1024);
    assert_eq!(sr_b.buffer_pos(), 64 * 1024 + 2);
    assert_eq!(sr_b.read_status_code(&mut reader_b).await.unwrap(), 222);
    // `fill_more` compacted the 11-byte `"222 partial"` prefix to index 0, then consumed `"222 partial ok\r\n"` (16 bytes), leaving `"rest"` at `pos == 16`!
    assert_eq!(
        sr_b.buffer_pos(),
        16,
        "fill_more MUST compact to index 0 when pos >= 64 KiB and free space < 64 KiB"
    );
}

#[tokio::test]
async fn test_peek_yenc_payload_len_hint_multipart_singlepart_dot_stuffed_and_1byte_chunks() {
    let part_payload: Vec<u8> = (0..96u8).map(|i| i.wrapping_mul(13)).collect();
    let multipart_yenc = nzbrush_core::yenc::encode_yenc(
        &part_payload,
        "archive part=9 size=999999.bin",
        64,
        Some((2, 5, 97, 192, 480, None)),
    );
    let mut multipart_wire = b"222 0 <mp@test>\r\n".to_vec();
    multipart_wire.extend_from_slice(&dot_stuff_body(&multipart_yenc));

    // Single-part yEnc whose payload produces leading dots on the wire and whose filename
    // embeds `part=` / `size=` tokens that must NOT confuse header parsing.
    let mut single_payload = vec![b'.'.wrapping_sub(42); 8];
    single_payload.extend((0..56u8).map(|i| i.wrapping_add(7)));
    let single_yenc =
        nzbrush_core::yenc::encode_yenc(&single_payload, "single part=2 size=999999.bin", 32, None);
    let mut single_wire = b"222 0 <sp@test>\r\n".to_vec();
    single_wire.extend_from_slice(&dot_stuff_body(&single_yenc));

    for chunk_size in [1usize, 2, 7, 31, 4096] {
        // 1. Multipart `=ybegin` + `=ypart`
        let mut reader = ChunkedReader {
            data: &multipart_wire,
            pos: 0,
            chunk_size,
        };
        let mut sr = NntpStreamReader::with_capacity(4096);
        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        let consumed_before = sr.bytes_consumed();
        let pos_before = sr.buffer_pos();
        let hint = sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap();
        assert_eq!(hint, Some(part_payload.len()));
        assert_eq!(sr.bytes_consumed(), consumed_before);
        if chunk_size == 4096 {
            assert_eq!(sr.buffer_pos(), pos_before);
        }
        let (_blen, frame) = sr
            .read_multiline_yenc_with_hint(&mut reader, hint.unwrap())
            .await
            .unwrap();
        let frame = frame.unwrap();
        assert_eq!(frame.data, part_payload);
        assert_eq!(frame.offset, 96);

        // 2. Single-part `=ybegin`
        let mut reader = ChunkedReader {
            data: &single_wire,
            pos: 0,
            chunk_size,
        };
        let mut sr = NntpStreamReader::with_capacity(4096);
        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        let consumed_before = sr.bytes_consumed();
        let hint = sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap();
        assert_eq!(hint, Some(single_payload.len()));
        assert_eq!(sr.bytes_consumed(), consumed_before);
        let (_blen, frame) = sr
            .read_multiline_yenc_with_hint(&mut reader, hint.unwrap())
            .await
            .unwrap();
        assert_eq!(frame.unwrap().data, single_payload);

        // 3. Dot-stuffed leading lines (`..\r\n` and `..=ybegin ...`) and empty body `.\r\n`
        let dot_wire = concat!(
            "222 0 <d1@test>\r\n..\r\n..=ybegin line=128 size=10 name=fake.bin\r\n.\r\n",
            "222 0 <empty@test>\r\n.\r\n"
        )
        .as_bytes();
        let mut reader = ChunkedReader {
            data: dot_wire,
            pos: 0,
            chunk_size,
        };
        let mut sr = NntpStreamReader::with_capacity(4096);
        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        let consumed_before = sr.bytes_consumed();
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
            None
        );
        assert_eq!(sr.bytes_consumed(), consumed_before);
        let body1 = sr.read_multiline_body(&mut reader).await.unwrap();
        assert_eq!(body1, b".\r\n.=ybegin line=128 size=10 name=fake.bin\r\n");

        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
            None
        );
        let body2 = sr.read_multiline_body(&mut reader).await.unwrap();
        assert!(body2.is_empty());
    }
}

#[tokio::test]
async fn test_peek_yenc_payload_len_hint_pipelined_non_yenc_zero_consume_and_zero_blocking() {
    use tokio::io::AsyncWriteExt;

    let second_payload = b"hello pipelined yenc payload!";
    let second_yenc = nzbrush_core::yenc::encode_yenc(second_payload, "second.bin", 128, None);
    let mut second_resp = b"222 0 <second@test>\r\n".to_vec();
    second_resp.extend_from_slice(&dot_stuff_body(&second_yenc));

    // 1. Back-to-back pipelined responses on the same stream across 1-byte and full chunks:
    //    `222 ...\r\nbad\r\n.\r\n` followed immediately by `222 ...\r\n=ybegin ...`.
    let mut combined = b"222 0 <first@test>\r\nbad\r\n.\r\n".to_vec();
    combined.extend_from_slice(&second_resp);
    for chunk_size in [1usize, 4096] {
        let mut reader = ChunkedReader {
            data: &combined,
            pos: 0,
            chunk_size,
        };
        let mut sr = NntpStreamReader::with_capacity(4096);
        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        let pos_before = sr.buffer_pos();
        let consumed_before = sr.bytes_consumed();
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
            None
        );
        assert_eq!(sr.bytes_consumed(), consumed_before);
        if chunk_size == 4096 {
            assert_eq!(sr.buffer_pos(), pos_before);
        }
        assert_eq!(
            sr.read_multiline_body(&mut reader).await.unwrap(),
            b"bad\r\n"
        );

        assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
        let consumed_second = sr.bytes_consumed();
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
            Some(second_payload.len())
        );
        assert_eq!(sr.bytes_consumed(), consumed_second);
        let (_blen, frame) = sr
            .read_multiline_yenc_with_hint(&mut reader, second_payload.len())
            .await
            .unwrap();
        assert_eq!(frame.unwrap().data, second_payload);
    }

    // 2. Live open duplex socket where the peer sends ONLY `222 ...\r\nbad\r\n.\r\n` (kept open,
    //    no EOF, 2nd pipelined response NOT sent yet): peek MUST return `Ok(None)` immediately
    //    without blocking for bytes after `.\r\n`.
    let (mut client, mut server) = tokio::io::duplex(4096);
    server.write_all(b"222 0 <live1@test>\r\n").await.unwrap();
    let mut sr = NntpStreamReader::with_capacity(4096);
    assert_eq!(sr.read_status_code(&mut client).await.unwrap(), 222);
    // Body arrives in a separate packet while `sr.pos == sr.filled`.
    server.write_all(b"bad\r\n.\r\n").await.unwrap();
    let consumed_before = sr.bytes_consumed();
    let peek_out = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        sr.peek_yenc_payload_len_hint(&mut client),
    )
    .await
    .expect("peek_yenc_payload_len_hint must never block past short non-yEnc body")
    .unwrap();
    assert_eq!(peek_out, None);
    assert_eq!(sr.bytes_consumed(), consumed_before);
    assert_eq!(
        sr.read_multiline_body(&mut client).await.unwrap(),
        b"bad\r\n"
    );

    // Now send the 2nd pipelined response on the same live stream and verify synchronization.
    server.write_all(&second_resp).await.unwrap();
    assert_eq!(sr.read_status_code(&mut client).await.unwrap(), 222);
    assert_eq!(
        sr.peek_yenc_payload_len_hint(&mut client).await.unwrap(),
        Some(second_payload.len())
    );
    let (_blen, frame) = sr
        .read_multiline_yenc_with_hint(&mut client, second_payload.len())
        .await
        .unwrap();
    assert_eq!(frame.unwrap().data, second_payload);

    // 3. Leading blank & text preamble lines before `=ybegin`, preamble followed by `.\r\n`,
    //    and preamble spanning across a small 64-byte read buffer before a 2nd pipelined reply.
    let p1 = vec![0x5Au8; 64 * 1024];
    let mut pre_yenc = b"\r\nX-Banner: preamble\r\nMore text\r\n\r\n".to_vec();
    pre_yenc.extend_from_slice(&nzbrush_core::yenc::encode_yenc(
        &p1,
        "pre.bin",
        128,
        Some((1, 2, 1, p1.len() as u64, 128 * 1024, None)),
    ));
    let mut wire = b"222 0 <pre1@test>\r\n".to_vec();
    wire.extend_from_slice(&dot_stuff_body(&pre_yenc));
    wire.extend_from_slice(b"222 0 <pre_term@test>\r\n\r\nJust preamble\r\n.\r\n");
    wire.extend_from_slice(&second_resp);
    for (chunk_size, buf_cap) in [
        (1usize, 64usize),
        (19usize, 64usize),
        (4096usize, 4096usize),
    ] {
        let mut r = ChunkedReader {
            data: &wire,
            pos: 0,
            chunk_size,
        };
        let mut sr = NntpStreamReader::with_capacity(buf_cap);
        assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
        let c0 = sr.bytes_consumed();
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(),
            Some(p1.len())
        );
        assert_eq!(sr.bytes_consumed(), c0);
        let (_, f1) = sr
            .read_multiline_yenc_with_hint(&mut r, p1.len())
            .await
            .unwrap();
        assert_eq!(f1.unwrap().data, p1);
        assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
        assert_eq!(sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(), None);
        assert_eq!(
            sr.read_multiline_body(&mut r).await.unwrap(),
            b"\r\nJust preamble\r\n"
        );
        assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(),
            Some(second_payload.len())
        );
        let (_, f2) = sr
            .read_multiline_yenc_with_hint(&mut r, second_payload.len())
            .await
            .unwrap();
        assert_eq!(f2.unwrap().data, second_payload);
    }
}
