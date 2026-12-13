//! Pure-Rust, MIT-licensed RAR4 and RAR5 parser, decompressor, real AES-CBC/PBKDF2 decryptor,
//! multi-volume assembler, Direct Unpack streamer, and spec-compliant archive writer.

mod bitstream;
mod blake2sp;
mod codec;
mod crypto;
mod decode;
mod headers;
mod headers_write;
pub mod lz;
mod ppmd;
#[cfg(test)]
mod tests;
mod vm;

pub use blake2sp::Blake2spHasher;
pub use codec::{
    compress_rar5_stream, decompress_rar4_stream, decompress_rar4_stream_to_writer,
    decompress_rar4_stream_with_state, decompress_rar5_stream, rar5_dict_size, Rar5StreamDecoder,
    RarArchiveDecoderState, RAR4_DICT_SIZE, RAR5_DICT_UNKNOWN,
};
pub use crypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, rar4_derive_aes128_key_iv, rar4_derive_aes128_key_iv_ex,
    rar5_derive_keys, rar5_mac_blake2, rar5_mac_crc32, AesCbcStreamDecryptor, AesCbcStreamReader,
    Rar5DerivedKeys,
};
pub(crate) use crypto::{rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached, RarKeyCache};
pub(crate) use decode::decode_rar_file_to_file_confirmed;
pub use decode::{
    decode_rar_file_payload, decode_rar_file_payload_ex, decode_rar_file_to_file,
    decode_rar_file_to_file_cancellable, decode_rar_file_to_file_with_options, RarDecodeFailure,
    RarFileStreamSpec,
};
pub(in crate::archive) use decode::{
    decode_rar_file_payload_spec, decode_rar_file_to_file_observed, RarDecodeWriteObserver,
};
pub(crate) use headers::{
    is_plausible_rar4_file_chunk_fields, parse_rar_volume_headers_from_file_cached,
};
pub use headers::{
    parse_any_rar_volume, parse_any_rar_volume_with_password, parse_rar4_unified,
    parse_rar4_unified_with_password, parse_rar5_volume, parse_rar5_volume_with_password,
    parse_rar_volume_headers_from_file, parse_rar_volume_headers_from_file_cancellable,
    MultiVolumeChunkReader, Rar5EncryptionInfo, RarChunkDiskSlice, RarChunkHeaderRef,
    RarMemberSpec, RarVolumeHeaderInfo, UnifiedRarChunk, UnifiedRarVolume, RAR4_SIGNATURE,
    RAR5_SIGNATURE,
};
#[cfg(test)]
pub(in crate::archive) use headers_write::{
    create_rar4_hp_volumes, create_rar5_hp_volumes, encode_rar4_raw_volume, encode_rar5_raw_volume,
    Rar4Endarc, Rar4RawEntry, Rar5RawEntry,
};
pub use headers_write::{create_rar4_volumes_real, create_rar5_volumes};
