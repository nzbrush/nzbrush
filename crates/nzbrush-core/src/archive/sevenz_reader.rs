//! Shared streaming entry visitor for extraction, NZB containers and PAR2 prescan.
use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, Error, Password};
use std::io::{self, Read, Seek, SeekFrom};

pub(super) const MEMORY_KIB: usize = 1024 * 1024;
pub(crate) fn error(message: impl Into<String>) -> Error {
    Error::Other(message.into().into())
}

pub(crate) fn visit<R: Read + Seek>(
    mut source: R,
    password: Password,
    memory_kib: usize,
    mut each: impl FnMut(&ArchiveEntry, &mut dyn Read) -> Result<bool, Error>,
) -> Result<(), Error> {
    let archive = read_archive(&mut source, &password, memory_kib)?;
    let total = archive
        .files
        .iter()
        .try_fold(0u64, |n, file| n.checked_add(file.size()));
    let _progress = crate::logging::work_progress::track("unpack", total);
    for index in 0..archive.blocks.len() {
        visit_block(&archive, &password, index, &mut source, &mut each)?;
    }
    for (file, block) in archive
        .files
        .iter()
        .zip(&archive.stream_map.file_block_index)
    {
        if block.is_none() && !each(file, &mut io::empty())? {
            break;
        }
    }
    Ok(())
}

pub(super) fn visit_block<R: Read + Seek>(
    archive: &Archive,
    password: &Password,
    index: usize,
    reader: &mut R,
    each: &mut impl FnMut(&ArchiveEntry, &mut dyn Read) -> Result<bool, Error>,
) -> Result<(), Error> {
    let block = &archive.blocks[index];
    let decoder = BlockDecoder::new(1, index, archive, password, reader);
    // The library handles the general coder graph but has no Deflate64
    // decoder. Accept only the two known single-input layouts here.
    const DEFLATE64: &[u8] = &[4, 1, 9];
    let mut chain = block.ordered_coder_iter();
    let aes = match (chain.next(), chain.next()) {
        (Some((_, codec)), None)
            if block.coders.len() == 1 && codec.encoder_method_id() == DEFLATE64 =>
        {
            None
        }
        (Some((_, cipher)), Some((_, codec)))
            if block.coders.len() == 2
                && cipher.encoder_method_id() == sevenz_rust2::EncoderMethod::ID_AES256_SHA256
                && codec.encoder_method_id() == DEFLATE64 =>
        {
            Some(cipher)
        }
        _ => return decoder.for_each_entries(each).map(|_| ()),
    };
    let sizes = archive.pack_sizes();
    if sizes.len() != archive.blocks.len() {
        return Err(Error::UnsupportedCompressionMethod(
            "Deflate64 with multi-input blocks".into(),
        ));
    }
    let start = sizes[..index]
        .iter()
        .try_fold(archive.pack_pos(), |a, b| a.checked_add(*b))
        .and_then(|v| v.checked_add(32))
        .ok_or_else(|| error("7z packed offset overflow"))?;
    let first = archive.stream_map.block_first_file_index[index];
    let entries = &archive.files[first..first + decoder.entry_count()];
    reader.seek(SeekFrom::Start(start))?;
    let packed = reader.take(sizes[index]);
    let input: Box<dyn Read + '_> = if let Some(cipher) = aes {
        let size = block.get_unpack_size_for_coder(cipher);
        if !sizes[index].is_multiple_of(16) || size > sizes[index] || sizes[index] - size >= 16 {
            return Err(error("Invalid 7z AES block length"));
        }
        let (key, iv) = aes_material(cipher.properties(), password)?;
        Box::new(super::rar::AesCbcStreamReader::new(packed, &key, &iv).take(size))
    } else {
        Box::new(packed)
    };
    let mut stream = Checked {
        inner: deflate64::Deflate64Decoder::new(input),
        crc: crc32fast::Hasher::new(),
    };
    let mut total = 0u64;
    for file in entries {
        let mut part = Checked {
            inner: stream.by_ref().take(file.size()),
            crc: crc32fast::Hasher::new(),
        };
        if !each(file, &mut part)? {
            return Ok(());
        }
        io::copy(&mut part, &mut io::sink())?;
        if part.inner.limit() != 0 || (file.has_crc && u64::from(part.crc.finalize()) != file.crc) {
            return Err(Error::ChecksumVerificationFailed);
        }
        total = total
            .checked_add(file.size())
            .ok_or_else(|| error("7z file size overflow"))?;
    }
    if total != block.get_unpack_size()
        || stream.read(&mut [0])? != 0
        || (block.has_crc && u64::from(stream.crc.finalize()) != block.crc)
    {
        return Err(Error::ChecksumVerificationFailed);
    }
    Ok(())
}

struct Checked<R> {
    inner: R,
    crc: crc32fast::Hasher,
}
impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        Ok(n)
    }
}

// The upstream recovery scan handles encoded headers and MainStreamsInfo,
// but an interrupted archive of empty files starts directly with FilesInfo.
// Reconstruct the missing locator in memory only for that bounded layout.
pub(super) fn read_archive<R: Read + Seek>(
    source: &mut R,
    password: &Password,
    memory_kib: usize,
) -> Result<Archive, Error> {
    let original = match Archive::read_with_memory_limit(source, password, memory_kib) {
        Err(e @ Error::Other(_)) => e,
        result => return result,
    };
    let size = source.seek(SeekFrom::End(0))?;
    if !(36..=1024 * 1024).contains(&size) {
        return Err(original);
    }
    source.rewind()?;
    let mut prefix = [0; 34];
    source.read_exact(&mut prefix)?;
    if prefix[8..32] != [0; 24] || prefix[32..] != [1, 5] {
        return Err(original);
    }
    let mut bytes = vec![0; size as usize];
    bytes[..34].copy_from_slice(&prefix);
    source.read_exact(&mut bytes[34..])?;
    bytes[20..28].copy_from_slice(&(size - 32).to_le_bytes());
    let next = crc32fast::hash(&bytes[32..]);
    bytes[28..32].copy_from_slice(&next.to_le_bytes());
    let start = crc32fast::hash(&bytes[12..32]);
    bytes[8..12].copy_from_slice(&start.to_le_bytes());
    let archive =
        Archive::read_with_memory_limit(&mut io::Cursor::new(bytes), password, memory_kib)?;
    if !archive.blocks.is_empty() || archive.files.iter().any(|f| f.has_stream || f.size != 0) {
        return Err(original);
    }
    Ok(archive)
}

// 7zAES coder properties carry the KDF exponent and the salt and IV lengths.
// Key derivation covers a single SHA-256 stream of salt, UTF-16LE password
// and a little-endian counter for each iteration.
fn aes_material(properties: &[u8], password: &Password) -> Result<([u8; 32], [u8; 16]), Error> {
    if password.is_empty() {
        return Err(Error::PasswordRequired);
    }
    let &[flags, lengths, ref rest @ ..] = properties else {
        return Err(error("Truncated 7z AES parameters"));
    };
    let power = flags & 63;
    let salt_len = usize::from((flags >> 7) + (lengths >> 4));
    let iv_len = usize::from(((flags >> 6) & 1) + (lengths & 15));
    if rest.len() != salt_len + iv_len {
        return Err(error("Invalid 7z AES parameters"));
    }
    let (salt, nonce) = rest.split_at(salt_len);
    let mut iv = [0; 16];
    iv[..iv_len].copy_from_slice(nonce);
    let mut key = [0; 32];
    let pw = password.as_slice();
    if power == 63 {
        key[..salt_len].copy_from_slice(salt);
        let n = pw.len().min(key.len() - salt_len);
        key[salt_len..salt_len + n].copy_from_slice(&pw[..n]);
    } else {
        if power > 24 || pw.len() > 2048 {
            return Err(Error::Unsupported(
                "7z AES key derivation exceeds limits".into(),
            ));
        }
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        for i in 0..(1u64 << power) {
            digest.update(salt);
            digest.update(pw);
            digest.update(&i.to_le_bytes());
        }
        key.copy_from_slice(digest.finish().as_ref());
    }
    Ok((key, iv))
}
