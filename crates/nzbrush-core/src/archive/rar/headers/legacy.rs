//! RE~^ archives (RAR 1.3/1.4). Main and file sizes include any embedded comments.
//! See bitplane/rar-research, RAR13_FORMAT_SPECIFICATION sections 2, 3, 8, 11.
use super::*;

pub(super) const MAGIC: &[u8] = b"RE~^";

pub(super) fn parse<S: RarHeaderSource>(
    src: &mut S,
    cancel: Option<&AtomicBool>,
) -> Result<ParsedRarHeaders<S::ChunkOut>> {
    let total = src.total_len();
    let truncated = "Truncated legacy RAR header";
    let main = src.read_slice_at(0, 7, truncated)?;
    let mut pos = u64::from(u16::from_le_bytes([main[4], main[5]]));
    let flags = main[6];
    if !(7..=total).contains(&pos) {
        return Err(NzbError::Archive(truncated.into()));
    }
    let mut chunks = Vec::new();
    let mut first = true;
    let mut more = false;
    while pos < total {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        let h = src.read_slice_at(pos, 21, truncated)?;
        let packed = u64::from(u32::from_le_bytes(h[..4].try_into().unwrap()));
        let size = u64::from(u32::from_le_bytes(h[4..8].try_into().unwrap()));
        let checksum = u16::from_le_bytes([h[8], h[9]]);
        let header_len = u64::from(u16::from_le_bytes([h[10], h[11]]));
        let directory = h[16] & 16 != 0;
        let attr = h[17];
        let name_len = usize::from(h[19]);
        let method = h[20];
        if h[18] != 2 || method > 5 {
            return Err(NzbError::Archive(
                "Unsupported legacy RAR member version or method".into(),
            ));
        }
        if name_len == 0 || header_len < 21 + name_len as u64 {
            return Err(NzbError::Archive(truncated.into()));
        }
        let offset = pos
            .checked_add(header_len)
            .ok_or_else(|| NzbError::Archive(truncated.into()))?;
        let end = offset
            .checked_add(packed)
            .filter(|&n| n <= total)
            .ok_or_else(|| NzbError::Archive("Truncated legacy RAR body".into()))?;
        if !directory {
            let stamp = u32::from_le_bytes(h[12..16].try_into().unwrap());
            let name =
                decode_rar4_unicode_name(src.read_slice_at(pos + 21, name_len, truncated)?, false);
            let continuation = attr & 1 != 0;
            if chunks.is_empty() {
                first = !continuation;
            }
            more = attr & 2 != 0;
            let spec = RarMemberSpec {
                mtime: Some(MemberTime::Dos(stamp)),
                is_rar5: false,
                unpacked_size: size,
                unp_unknown: false,
                // Share the final-part checksum slot, but select the rolling 16-bit
                // algorithm by UnpVer at the plaintext writer.
                file_crc32: u32::from(checksum),
                has_crc32: !more,
                blake2sp: None,
                method: 0x30 + method,
                unp_ver: 13,
                is_solid: flags & 8 != 0 && !chunks.is_empty(),
                use_large_dc: false,
                dict_size: 65536,
                encrypted: attr & 4 != 0,
                rar4_salt: None,
                rar5_crypt: None,
            };
            chunks.push(src.build_chunk(name, continuation, more, spec, offset, packed));
        }
        pos = end;
    }
    Ok(ParsedRarHeaders {
        is_rar5: false,
        is_multivolume: flags & 1 != 0,
        is_first_volume: first,
        has_next_volume: more,
        volume_number: None,
        header_encrypted: false,
        header_decrypted_ok: false,
        confirmed_rar350_mode: None,
        chunks,
    })
}
