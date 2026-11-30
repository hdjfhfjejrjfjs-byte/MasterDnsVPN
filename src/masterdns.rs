use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

use aes::Aes192;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInPlace, KeyInit as AeadKeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use sha2::Sha256;

use crate::goutil::{
    go_base32_decode, go_raw_base64_decode, go_trim_dot_suffix, go_trim_space, set_corrupt_offset,
};

type Aes192Gcm = AesGcm<Aes192, U12>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdError {
    InvalidLowerBase36 = 1,
    InvalidLowerBase32 = 2,
    InvalidRawBase64 = 3,
    InvalidCodecMethod = 4,
    InvalidCiphertext = 5,
    DecompressedTooLarge = 6,
    CompressionFailed = 7,
    VpnPacketTooShort = 8,
    VpnInvalidPacketType = 9,
    VpnInvalidHeaderCheck = 10,
    VpnInvalidEncodedData = 11,
    VpnCodecUnavailable = 12,
    VpnInvalidCompressedPayload = 13,
    DnsPacketTooShort = 14,
    DnsInvalidName = 15,
    DnsInvalidQuestion = 16,
    DnsInvalidAnswer = 17,
    DnsNotDnsMessage = 18,
    DnsNotDnsRequest = 19,
    DnsTxtAnswerMissing = 20,
    DnsTxtAnswerMalformed = 21,
    DnsTxtAnswerTooLarge = 22,
    /// x/crypto/chacha20 panics with "chacha20: counter overflow"; the Go side re-raises it.
    ChaChaCounterOverflow = 23,
}

impl MdError {
    #[inline]
    pub fn code(self) -> i32 {
        self as i32
    }
}

impl std::fmt::Display for MdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for MdError {}

// ============================================================================
// 1. basecodec (LowerBase36, LowerBase32, RawBase64)
// ============================================================================

const LOWER_BASE36_ALPHABET: [u8; 36] = *b"0123456789abcdefghijklmnopqrstuvwxyz";
const LOWER_BASE36_ENC_CHARS: [usize; 8] = [0, 2, 4, 5, 7, 8, 10, 11];
const LOWER_BASE36_DEC_BYTES: [usize; 12] = [0, 0, 1, 0, 2, 3, 0, 4, 5, 0, 6, 7];

const LOWER_BASE36_DECODE_MAP: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 36 {
        let ch = LOWER_BASE36_ALPHABET[i];
        table[ch as usize] = i as u8;
        if ch >= b'a' && ch <= b'z' {
            table[(ch - b'a' + b'A') as usize] = i as u8;
        }
        i += 1;
    }
    table
};

#[inline]
pub fn encoded_len_lower_base36(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (n / 7) * 11 + LOWER_BASE36_ENC_CHARS[n % 7]
}

#[inline]
fn write_base36_block(dst: &mut [u8], mut val: u64) {
    for slot in dst.iter_mut().rev() {
        *slot = LOWER_BASE36_ALPHABET[(val % 36) as usize];
        val /= 36;
    }
}

pub fn encode_lower_base36(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u8; encoded_len_lower_base36(data.len())];
    let mut offset = 0usize;
    let mut src = data;

    while src.len() >= 7 {
        let val = ((src[0] as u64) << 48)
            | ((src[1] as u64) << 40)
            | ((src[2] as u64) << 32)
            | ((src[3] as u64) << 24)
            | ((src[4] as u64) << 16)
            | ((src[5] as u64) << 8)
            | (src[6] as u64);
        write_base36_block(&mut out[offset..offset + 11], val);
        offset += 11;
        src = &src[7..];
    }

    if !src.is_empty() {
        let mut val = 0u64;
        for &b in src {
            val = (val << 8) | (b as u64);
        }
        let char_count = LOWER_BASE36_ENC_CHARS[src.len()];
        write_base36_block(&mut out[offset..offset + char_count], val);
    }
    out
}

pub fn decode_lower_base36(data: &[u8]) -> Result<Vec<u8>, MdError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let blocks = data.len() / 11;
    let rem = data.len() % 11;
    let decoded_rem = LOWER_BASE36_DEC_BYTES[rem];
    if rem != 0 && decoded_rem == 0 {
        return Err(MdError::InvalidLowerBase36);
    }
    let total_bytes = blocks * 7 + decoded_rem;
    let mut out = vec![0u8; total_bytes];
    let mut offset = 0usize;
    let mut src = data;

    while !src.is_empty() {
        let (block_size, char_count) = if src.len() >= 11 {
            (7usize, 11usize)
        } else {
            (LOWER_BASE36_DEC_BYTES[src.len()], src.len())
        };
        let mut val = 0u64;
        for &ch in &src[..char_count] {
            let digit = LOWER_BASE36_DECODE_MAP[ch as usize];
            if digit == 0xFF {
                return Err(MdError::InvalidLowerBase36);
            }
            val = val.wrapping_mul(36).wrapping_add(digit as u64);
        }
        for i in (0..block_size).rev() {
            out[offset + i] = val as u8;
            val >>= 8;
        }
        offset += block_size;
        src = &src[char_count..];
    }
    Ok(out)
}

const LOWER_BASE32_ALPHABET: [u8; 32] = *b"abcdefghijklmnopqrstuvwxyz234567";

#[inline]
pub fn encoded_len_lower_base32(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (n / 5) * 8 + ((n % 5) * 8).div_ceil(5)
}

pub fn encode_lower_base32(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(encoded_len_lower_base32(data.len()));
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | (b as u64);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(LOWER_BASE32_ALPHABET[((acc >> bits) & 0x1F) as usize]);
        }
    }
    if bits > 0 {
        out.push(LOWER_BASE32_ALPHABET[((acc << (5 - bits)) & 0x1F) as usize]);
    }
    out
}

/// Go `DecodeLowerBase32`: ASCII upper case folded, then `encoding/base32` (NoPadding) semantics.
/// On error the `CorruptInputError` offset is left in [`crate::goutil::last_corrupt_offset`].
pub fn decode_lower_base32(data: &[u8]) -> Result<Vec<u8>, MdError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let normalized: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    go_base32_decode(&normalized).map_err(|off| {
        set_corrupt_offset(off);
        MdError::InvalidLowerBase32
    })
}

#[inline]
pub fn encoded_raw_base64_len(n: usize) -> usize {
    (n * 4).div_ceil(3)
}

pub fn encode_raw_base64(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    STANDARD_NO_PAD.encode(data).into_bytes()
}

/// Go `base64.RawStdEncoding.Decode` semantics (newlines skipped, trailing bits unchecked).
pub fn decode_raw_base64(data: &[u8]) -> Result<Vec<u8>, MdError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    go_raw_base64_decode(data).map_err(|off| {
        set_corrupt_offset(off);
        MdError::InvalidRawBase64
    })
}

// ============================================================================
// 2. security (Codec methods 0..=5)
// ============================================================================

const CHACHA_NONCE_SIZE: usize = 16;
const AES_NONCE_SIZE: usize = 12;

enum SecurityCipher {
    None,
    Xor([u8; 32]),
    ChaCha20([u8; 32]),
    Aes128(Box<Aes128Gcm>),
    Aes192(Box<Aes192Gcm>),
    Aes256(Box<Aes256Gcm>),
}

pub struct SecurityCodec {
    method: i32,
    cipher: SecurityCipher,
}

impl SecurityCodec {
    pub fn new(method: i32, raw_key: &[u8]) -> Result<Self, MdError> {
        let cipher = match method {
            0 => SecurityCipher::None,
            1 => {
                let mut key = [0u8; 32];
                let n = raw_key.len().min(32);
                key[..n].copy_from_slice(&raw_key[..n]);
                SecurityCipher::Xor(key)
            }
            2 => {
                let sum = Sha256::digest(raw_key);
                let mut key = [0u8; 32];
                key.copy_from_slice(&sum);
                SecurityCipher::ChaCha20(key)
            }
            3 => {
                let sum = Md5::digest(raw_key);
                let aead = Aes128Gcm::new_from_slice(&sum).map_err(|_| MdError::InvalidCodecMethod)?;
                SecurityCipher::Aes128(Box::new(aead))
            }
            4 => {
                let mut key = [0u8; 24];
                let n = raw_key.len().min(24);
                key[..n].copy_from_slice(&raw_key[..n]);
                let aead = Aes192Gcm::new_from_slice(&key).map_err(|_| MdError::InvalidCodecMethod)?;
                SecurityCipher::Aes192(Box::new(aead))
            }
            5 => {
                let sum = Sha256::digest(raw_key);
                let aead = Aes256Gcm::new_from_slice(&sum).map_err(|_| MdError::InvalidCodecMethod)?;
                SecurityCipher::Aes256(Box::new(aead))
            }
            _ => return Err(MdError::InvalidCodecMethod),
        };
        Ok(Self { method, cipher })
    }

    #[inline]
    pub fn method(&self) -> i32 {
        self.method
    }

    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, MdError> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        match &self.cipher {
            SecurityCipher::None => Ok(data.to_vec()),
            SecurityCipher::Xor(key) => {
                let mut out = vec![0u8; data.len()];
                for (i, &b) in data.iter().enumerate() {
                    out[i] = b ^ key[i % 32];
                }
                Ok(out)
            }
            SecurityCipher::ChaCha20(key) => {
                let mut out = vec![0u8; CHACHA_NONCE_SIZE + data.len()];
                getrandom::getrandom(&mut out[..CHACHA_NONCE_SIZE])
                    .map_err(|_| MdError::InvalidCiphertext)?;
                let counter = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
                let mut nonce12 = [0u8; 12];
                nonce12.copy_from_slice(&out[4..CHACHA_NONCE_SIZE]);
                out[CHACHA_NONCE_SIZE..].copy_from_slice(data);
                chacha_counter_check(counter, data.len())?;
                let mut stream = ChaCha20::new(key.into(), (&nonce12).into());
                stream
                    .try_seek((counter as u64) * 64)
                    .map_err(|_| MdError::InvalidCiphertext)?;
                stream.apply_keystream(&mut out[CHACHA_NONCE_SIZE..]);
                Ok(out)
            }
            SecurityCipher::Aes128(aead) => seal_aes_gcm(aead.as_ref(), data),
            SecurityCipher::Aes192(aead) => seal_aes_gcm(aead.as_ref(), data),
            SecurityCipher::Aes256(aead) => seal_aes_gcm(aead.as_ref(), data),
        }
    }

    /// Returns `Ok(None)` when `data` is empty on methods 2..=5 (matching Go's `return nil, nil`),
    /// and `Ok(Some(vec![]))` on methods 0..=1.
    pub fn decrypt(&self, data: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        match &self.cipher {
            SecurityCipher::None => Ok(Some(data.to_vec())),
            SecurityCipher::Xor(key) => {
                if data.is_empty() {
                    return Ok(Some(Vec::new()));
                }
                let mut out = vec![0u8; data.len()];
                for (i, &b) in data.iter().enumerate() {
                    out[i] = b ^ key[i % 32];
                }
                Ok(Some(out))
            }
            SecurityCipher::ChaCha20(key) => {
                if data.is_empty() {
                    return Ok(None);
                }
                if data.len() <= CHACHA_NONCE_SIZE {
                    return Err(MdError::InvalidCiphertext);
                }
                let counter = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                let mut nonce12 = [0u8; 12];
                nonce12.copy_from_slice(&data[4..CHACHA_NONCE_SIZE]);
                let mut out = data[CHACHA_NONCE_SIZE..].to_vec();
                chacha_counter_check(counter, out.len())?;
                let mut stream = ChaCha20::new(key.into(), (&nonce12).into());
                stream
                    .try_seek((counter as u64) * 64)
                    .map_err(|_| MdError::InvalidCiphertext)?;
                stream.apply_keystream(&mut out);
                Ok(Some(out))
            }
            SecurityCipher::Aes128(aead) => open_aes_gcm(aead.as_ref(), data),
            SecurityCipher::Aes192(aead) => open_aes_gcm(aead.as_ref(), data),
            SecurityCipher::Aes256(aead) => open_aes_gcm(aead.as_ref(), data),
        }
    }

    pub fn encrypt_and_encode(&self, data: &[u8]) -> Result<Vec<u8>, MdError> {
        if self.method == 0 {
            return Ok(encode_lower_base36(data));
        }
        let enc = self.encrypt(data)?;
        Ok(encode_lower_base36(&enc))
    }

    pub fn decode_and_decrypt(&self, data: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        let decoded = decode_lower_base36(data)?;
        if self.method == 0 {
            return Ok(Some(decoded));
        }
        self.decrypt(&decoded)
    }
}

/// x/crypto/chacha20 `XORKeyStream` panics when `counter + ceil(len/64)` passes 2^32.
fn chacha_counter_check(counter: u32, len: usize) -> Result<(), MdError> {
    let blocks = (len as u64).div_ceil(64);
    if counter as u64 + blocks > (1u64 << 32) {
        return Err(MdError::ChaChaCounterOverflow);
    }
    Ok(())
}

fn seal_aes_gcm<A>(aead: &A, data: &[u8]) -> Result<Vec<u8>, MdError>
where
    A: AeadInPlace<NonceSize = U12, TagSize = aes_gcm::aead::consts::U16>,
{
    let mut nonce = [0u8; AES_NONCE_SIZE];
    getrandom::getrandom(&mut nonce).map_err(|_| MdError::InvalidCiphertext)?;
    let mut out = Vec::with_capacity(AES_NONCE_SIZE + data.len() + 16);
    out.extend_from_slice(&nonce);
    let mut buf = data.to_vec();
    let tag = aead
        .encrypt_in_place_detached(aes_gcm::Nonce::from_slice(&nonce), b"", &mut buf)
        .map_err(|_| MdError::InvalidCiphertext)?;
    out.extend_from_slice(&buf);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

fn open_aes_gcm<A>(aead: &A, data: &[u8]) -> Result<Option<Vec<u8>>, MdError>
where
    A: AeadInPlace<NonceSize = U12, TagSize = aes_gcm::aead::consts::U16>,
{
    if data.is_empty() {
        return Ok(None);
    }
    if data.len() <= AES_NONCE_SIZE || data.len() - AES_NONCE_SIZE < 16 {
        return Err(MdError::InvalidCiphertext);
    }
    let nonce = &data[..AES_NONCE_SIZE];
    let body_and_tag = &data[AES_NONCE_SIZE..];
    let (ct, tag) = body_and_tag.split_at(body_and_tag.len() - 16);
    let mut plain = ct.to_vec();
    aead.decrypt_in_place_detached(
        aes_gcm::Nonce::from_slice(nonce),
        b"",
        &mut plain,
        aes_gcm::Tag::from_slice(tag),
    )
    .map_err(|_| MdError::InvalidCiphertext)?;
    Ok(Some(plain))
}

// ============================================================================
// 3. compression (OFF=0, ZSTD=1, LZ4=2, ZLIB/raw-deflate=3)
// ============================================================================

pub const COMP_OFF: u8 = 0;
pub const COMP_ZSTD: u8 = 1;
pub const COMP_LZ4: u8 = 2;
pub const COMP_ZLIB: u8 = 3;
pub const DEFAULT_MIN_COMP_SIZE: usize = 100;
pub const MAX_DECOMPRESSED_SIZE: usize = 10 * 1024 * 1024;

#[inline]
pub fn normalize_comp_type(value: u8) -> u8 {
    if value <= COMP_ZLIB {
        value
    } else {
        COMP_OFF
    }
}

pub fn compress_zstd(data: &[u8]) -> Result<Vec<u8>, MdError> {
    Ok(compress_to_vec(data, CompressionLevel::Fastest))
}

/// Decodes every zstd frame in `data` (skipping skippable frames), as klauspost's decoder does,
/// with the 10 MiB output cap.
pub fn decompress_zstd(data: &[u8]) -> Result<Vec<u8>, MdError> {
    use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
    let mut rest = data;
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() >= 8 && (rest[0] & 0xF0) == 0x50 && rest[1..4] == [0x2A, 0x4D, 0x18] {
            let len = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            if rest.len() - 8 < len {
                return Err(MdError::CompressionFailed);
            }
            rest = &rest[8 + len..];
            continue;
        }
        let mut cursor = rest;
        let decoder = match StreamingDecoder::new(&mut cursor) {
            Ok(d) => d,
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame { .. })) => {
                return Err(MdError::CompressionFailed)
            }
            Err(_) => return Err(MdError::CompressionFailed),
        };
        let budget = (MAX_DECOMPRESSED_SIZE + 1 - out.len()) as u64;
        let mut limited = decoder.take(budget);
        limited
            .read_to_end(&mut out)
            .map_err(|_| MdError::CompressionFailed)?;
        if out.len() > MAX_DECOMPRESSED_SIZE {
            return Err(MdError::DecompressedTooLarge);
        }
        drop(limited);
        rest = cursor;
    }
    Ok(out)
}

pub fn compress_lz4(data: &[u8]) -> Result<Vec<u8>, MdError> {
    if data.len() > u32::MAX as usize {
        return Err(MdError::CompressionFailed);
    }
    let out = lz4_flex::block::compress_prepend_size(data);
    if out.len() <= 4 {
        return Err(MdError::CompressionFailed);
    }
    Ok(out)
}

pub fn decompress_lz4(data: &[u8]) -> Result<Vec<u8>, MdError> {
    if data.len() < 4 {
        return Err(MdError::CompressionFailed);
    }
    let orig_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if orig_size > MAX_DECOMPRESSED_SIZE {
        return Err(MdError::DecompressedTooLarge);
    }
    let out = lz4_flex::block::decompress(&data[4..], orig_size)
        .map_err(|_| MdError::CompressionFailed)?;
    if out.len() != orig_size {
        return Err(MdError::CompressionFailed);
    }
    Ok(out)
}

pub fn compress_zlib(data: &[u8]) -> Result<Vec<u8>, MdError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(data)
        .map_err(|_| MdError::CompressionFailed)?;
    encoder.finish().map_err(|_| MdError::CompressionFailed)
}

pub fn decompress_zlib(data: &[u8]) -> Result<Vec<u8>, MdError> {
    let mut decoder = DeflateDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take((MAX_DECOMPRESSED_SIZE + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|_| MdError::CompressionFailed)?;
    if decoder.total_in() != data.len() as u64 {
        return Err(MdError::CompressionFailed);
    }
    if out.len() > MAX_DECOMPRESSED_SIZE {
        return Err(MdError::DecompressedTooLarge);
    }
    Ok(out)
}

pub fn compress_payload(data: &[u8], comp_type: u8, min_size: isize) -> (Vec<u8>, u8) {
    if data.is_empty() {
        return (Vec::new(), COMP_OFF);
    }
    let ct = normalize_comp_type(comp_type);
    if ct == COMP_OFF {
        return (data.to_vec(), COMP_OFF);
    }
    let threshold = if min_size <= 0 {
        DEFAULT_MIN_COMP_SIZE
    } else {
        min_size as usize
    };
    if data.len() <= threshold {
        return (data.to_vec(), COMP_OFF);
    }
    let res = match ct {
        COMP_ZSTD => compress_zstd(data),
        COMP_LZ4 => compress_lz4(data),
        COMP_ZLIB => compress_zlib(data),
        _ => return (data.to_vec(), COMP_OFF),
    };
    match res {
        Ok(comp) if comp.len() < data.len() => (comp, ct),
        _ => (data.to_vec(), COMP_OFF),
    }
}

pub fn try_decompress_payload(data: &[u8], comp_type: u8) -> Option<Vec<u8>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let ct = normalize_comp_type(comp_type);
    if ct == COMP_OFF {
        return Some(data.to_vec());
    }
    match ct {
        COMP_ZSTD => decompress_zstd(data).ok(),
        COMP_LZ4 => decompress_lz4(data).ok(),
        COMP_ZLIB => decompress_zlib(data).ok(),
        _ => Some(data.to_vec()),
    }
}

// ============================================================================
// 4. vpnproto (Parser, Builder, Payload, Packing)
// ============================================================================

pub const PACKET_MTU_UP_REQ: u8 = 0x01;
pub const PACKET_MTU_UP_RES: u8 = 0x02;
pub const PACKET_MTU_DOWN_REQ: u8 = 0x03;
pub const PACKET_MTU_DOWN_RES: u8 = 0x04;
pub const PACKET_SESSION_INIT: u8 = 0x05;
pub const PACKET_SESSION_ACCEPT: u8 = 0x06;
pub const PACKET_PING: u8 = 0x07;
pub const PACKET_PONG: u8 = 0x08;
pub const PACKET_STREAM_SYN: u8 = 0x09;
pub const PACKET_STREAM_SYN_ACK: u8 = 0x0A;
pub const PACKET_STREAM_CONNECTED: u8 = 0x0B;
pub const PACKET_STREAM_CONNECTED_ACK: u8 = 0x0C;
pub const PACKET_STREAM_CONNECT_FAIL: u8 = 0x0D;
pub const PACKET_STREAM_CONNECT_FAIL_ACK: u8 = 0x0E;
pub const PACKET_STREAM_DATA: u8 = 0x0F;
pub const PACKET_STREAM_DATA_ACK: u8 = 0x10;
pub const PACKET_STREAM_DATA_NACK: u8 = 0x11;
pub const PACKET_STREAM_RESEND: u8 = 0x12;
pub const PACKET_PACKED_CONTROL_BLOCKS: u8 = 0x13;
pub const PACKET_STREAM_CLOSE_WRITE: u8 = 0x14;
pub const PACKET_STREAM_CLOSE_WRITE_ACK: u8 = 0x15;
pub const PACKET_STREAM_CLOSE_READ: u8 = 0x16;
pub const PACKET_STREAM_CLOSE_READ_ACK: u8 = 0x17;
pub const PACKET_STREAM_RST: u8 = 0x18;
pub const PACKET_STREAM_RST_ACK: u8 = 0x19;
pub const PACKET_SOCKS5_SYN: u8 = 0x1A;
pub const PACKET_SOCKS5_SYN_ACK: u8 = 0x1B;
pub const PACKET_SOCKS5_CONNECT_FAIL: u8 = 0x1C;
pub const PACKET_SOCKS5_CONNECT_FAIL_ACK: u8 = 0x1D;
pub const PACKET_SOCKS5_RULESET_DENIED: u8 = 0x1E;
pub const PACKET_SOCKS5_RULESET_DENIED_ACK: u8 = 0x1F;
pub const PACKET_SOCKS5_NETWORK_UNREACHABLE: u8 = 0x20;
pub const PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK: u8 = 0x21;
pub const PACKET_SOCKS5_HOST_UNREACHABLE: u8 = 0x22;
pub const PACKET_SOCKS5_HOST_UNREACHABLE_ACK: u8 = 0x23;
pub const PACKET_SOCKS5_CONNECTION_REFUSED: u8 = 0x24;
pub const PACKET_SOCKS5_CONNECTION_REFUSED_ACK: u8 = 0x25;
pub const PACKET_SOCKS5_TTL_EXPIRED: u8 = 0x26;
pub const PACKET_SOCKS5_TTL_EXPIRED_ACK: u8 = 0x27;
pub const PACKET_SOCKS5_COMMAND_UNSUPPORTED: u8 = 0x28;
pub const PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK: u8 = 0x29;
pub const PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED: u8 = 0x2A;
pub const PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK: u8 = 0x2B;
pub const PACKET_SOCKS5_AUTH_FAILED: u8 = 0x2C;
pub const PACKET_SOCKS5_AUTH_FAILED_ACK: u8 = 0x2D;
pub const PACKET_SOCKS5_UPSTREAM_UNAVAILABLE: u8 = 0x2E;
pub const PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK: u8 = 0x2F;
pub const PACKET_SOCKS5_CONNECTED: u8 = 0x30;
pub const PACKET_SOCKS5_CONNECTED_ACK: u8 = 0x31;
pub const PACKET_DNS_QUERY_REQ: u8 = 0x32;
pub const PACKET_DNS_QUERY_RES: u8 = 0x33;
pub const PACKET_DNS_QUERY_REQ_ACK: u8 = 0x34;
pub const PACKET_DNS_QUERY_RES_ACK: u8 = 0x35;
pub const PACKET_SESSION_CLOSE: u8 = 0x36;
pub const PACKET_SESSION_BUSY: u8 = 0x37;
pub const PACKET_ERROR_DROP: u8 = 0xFF;

const PKT_FLAG_VALID: u8 = 1 << 0;
const PKT_FLAG_STREAM: u8 = 1 << 1;
const PKT_FLAG_SEQUENCE: u8 = 1 << 2;
const PKT_FLAG_FRAGMENT: u8 = 1 << 3;
const PKT_FLAG_COMPRESSION: u8 = 1 << 4;

const PACKET_FLAGS: [u8; 256] = {
    let mut flags = [0u8; 256];
    let valid_only: [u8; 11] = [
        PACKET_MTU_UP_RES,
        PACKET_MTU_DOWN_REQ,
        PACKET_SESSION_INIT,
        PACKET_SESSION_ACCEPT,
        PACKET_SESSION_BUSY,
        PACKET_SESSION_CLOSE,
        PACKET_PING,
        PACKET_PONG,
        PACKET_ERROR_DROP,
        PACKET_MTU_UP_REQ,
        PACKET_MTU_DOWN_RES,
    ];
    let mut i = 0;
    while i < valid_only.len() {
        flags[valid_only[i] as usize] |= PKT_FLAG_VALID;
        i += 1;
    }

    let stream_and_seq: [u8; 46] = [
        PACKET_STREAM_SYN,
        PACKET_STREAM_SYN_ACK,
        PACKET_STREAM_DATA,
        PACKET_STREAM_DATA_ACK,
        PACKET_STREAM_DATA_NACK,
        PACKET_STREAM_RESEND,
        PACKET_STREAM_CLOSE_WRITE,
        PACKET_STREAM_CLOSE_WRITE_ACK,
        PACKET_STREAM_CLOSE_READ,
        PACKET_STREAM_CLOSE_READ_ACK,
        PACKET_STREAM_RST,
        PACKET_STREAM_RST_ACK,
        PACKET_MTU_UP_REQ,
        PACKET_MTU_DOWN_RES,
        PACKET_SOCKS5_SYN,
        PACKET_SOCKS5_SYN_ACK,
        PACKET_STREAM_CONNECTED,
        PACKET_STREAM_CONNECTED_ACK,
        PACKET_STREAM_CONNECT_FAIL,
        PACKET_STREAM_CONNECT_FAIL_ACK,
        PACKET_SOCKS5_CONNECT_FAIL,
        PACKET_SOCKS5_CONNECT_FAIL_ACK,
        PACKET_SOCKS5_RULESET_DENIED,
        PACKET_SOCKS5_RULESET_DENIED_ACK,
        PACKET_SOCKS5_NETWORK_UNREACHABLE,
        PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK,
        PACKET_SOCKS5_HOST_UNREACHABLE,
        PACKET_SOCKS5_HOST_UNREACHABLE_ACK,
        PACKET_SOCKS5_CONNECTION_REFUSED,
        PACKET_SOCKS5_CONNECTION_REFUSED_ACK,
        PACKET_SOCKS5_TTL_EXPIRED,
        PACKET_SOCKS5_TTL_EXPIRED_ACK,
        PACKET_SOCKS5_COMMAND_UNSUPPORTED,
        PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK,
        PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED,
        PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK,
        PACKET_SOCKS5_AUTH_FAILED,
        PACKET_SOCKS5_AUTH_FAILED_ACK,
        PACKET_SOCKS5_UPSTREAM_UNAVAILABLE,
        PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK,
        PACKET_SOCKS5_CONNECTED,
        PACKET_SOCKS5_CONNECTED_ACK,
        PACKET_DNS_QUERY_REQ,
        PACKET_DNS_QUERY_RES,
        PACKET_DNS_QUERY_REQ_ACK,
        PACKET_DNS_QUERY_RES_ACK,
    ];
    let mut i = 0;
    while i < stream_and_seq.len() {
        flags[stream_and_seq[i] as usize] |= PKT_FLAG_VALID | PKT_FLAG_STREAM | PKT_FLAG_SEQUENCE;
        i += 1;
    }

    let frag: [u8; 9] = [
        PACKET_STREAM_DATA,
        PACKET_STREAM_RESEND,
        PACKET_SOCKS5_SYN,
        PACKET_DNS_QUERY_REQ,
        PACKET_DNS_QUERY_RES,
        PACKET_DNS_QUERY_REQ_ACK,
        PACKET_DNS_QUERY_RES_ACK,
        PACKET_MTU_UP_REQ,
        PACKET_MTU_DOWN_RES,
    ];
    let mut i = 0;
    while i < frag.len() {
        flags[frag[i] as usize] |= PKT_FLAG_FRAGMENT;
        i += 1;
    }

    let comp: [u8; 7] = [
        PACKET_STREAM_DATA,
        PACKET_STREAM_RESEND,
        PACKET_PACKED_CONTROL_BLOCKS,
        PACKET_DNS_QUERY_REQ,
        PACKET_DNS_QUERY_RES,
        PACKET_MTU_UP_REQ,
        PACKET_MTU_DOWN_RES,
    ];
    let mut i = 0;
    while i < comp.len() {
        flags[comp[i] as usize] |= PKT_FLAG_VALID | PKT_FLAG_COMPRESSION;
        i += 1;
    }

    flags
};

#[inline]
pub fn packet_flags_for(packet_type: u8) -> u8 {
    PACKET_FLAGS[packet_type as usize]
}

#[inline]
pub fn compute_header_check_byte(header: &[u8]) -> u8 {
    let mut acc = (header.len().wrapping_mul(17).wrapping_add(0x5D)) as u8;
    for (idx, &value) in header.iter().enumerate() {
        acc = acc.wrapping_add(value.wrapping_add(idx as u8));
        acc ^= value << (idx & 0x03);
    }
    acc
}

#[inline]
pub fn header_raw_size(packet_type: u8) -> usize {
    let flags = PACKET_FLAGS[packet_type as usize];
    if (flags & PKT_FLAG_VALID) == 0 {
        return 0;
    }
    let mut size = 4usize;
    if (flags & PKT_FLAG_STREAM) != 0 {
        size += 2;
    }
    if (flags & PKT_FLAG_SEQUENCE) != 0 {
        size += 2;
    }
    if (flags & PKT_FLAG_FRAGMENT) != 0 {
        size += 2;
    }
    if (flags & PKT_FLAG_COMPRESSION) != 0 {
        size += 1;
    }
    size
}

#[derive(Debug, Clone)]
pub struct VpnPacket {
    pub session_id: u8,
    pub packet_type: u8,
    pub session_cookie: u8,
    pub has_stream_id: bool,
    pub stream_id: u16,
    pub has_sequence_num: bool,
    pub sequence_num: u16,
    pub has_fragment_info: bool,
    pub fragment_id: u8,
    pub total_fragments: u8,
    pub has_compression_type: bool,
    pub compression_type: u8,
    pub header_length: usize,
    pub payload: Vec<u8>,
}

pub fn vpn_parse_at_offset(data: &[u8], start: usize) -> Result<VpnPacket, MdError> {
    let mut pkt = vpn_parse_header(data, start)?;
    pkt.payload = data[start + pkt.header_length..].to_vec();
    Ok(pkt)
}

/// Parses the header only; `payload` is left empty for the caller to slice.
pub fn vpn_parse_header(data: &[u8], start: usize) -> Result<VpnPacket, MdError> {
    if start >= data.len() {
        return Err(MdError::VpnPacketTooShort);
    }
    let data = &data[start..];
    if data.len() < 4 {
        return Err(MdError::VpnPacketTooShort);
    }
    let packet_type = data[1];
    let flags = PACKET_FLAGS[packet_type as usize];
    if (flags & PKT_FLAG_VALID) == 0 {
        return Err(MdError::VpnInvalidPacketType);
    }
    let min_len = header_raw_size(packet_type);
    if data.len() < min_len {
        return Err(MdError::VpnPacketTooShort);
    }

    let mut pkt = VpnPacket {
        session_id: data[0],
        packet_type,
        session_cookie: 0,
        has_stream_id: false,
        stream_id: 0,
        has_sequence_num: false,
        sequence_num: 0,
        has_fragment_info: false,
        fragment_id: 0,
        total_fragments: 0,
        has_compression_type: false,
        compression_type: 0,
        header_length: min_len,
        payload: Vec::new(),
    };

    let mut offset = 2usize;
    if (flags & PKT_FLAG_STREAM) != 0 {
        pkt.has_stream_id = true;
        pkt.stream_id = u16::from_be_bytes([data[offset], data[offset + 1]]);
        offset += 2;
    }
    if (flags & PKT_FLAG_SEQUENCE) != 0 {
        pkt.has_sequence_num = true;
        pkt.sequence_num = u16::from_be_bytes([data[offset], data[offset + 1]]);
        offset += 2;
    }
    if (flags & PKT_FLAG_FRAGMENT) != 0 {
        pkt.has_fragment_info = true;
        pkt.fragment_id = data[offset];
        pkt.total_fragments = data[offset + 1];
        offset += 2;
    }
    if (flags & PKT_FLAG_COMPRESSION) != 0 {
        pkt.has_compression_type = true;
        pkt.compression_type = data[offset];
        offset += 1;
    }

    pkt.session_cookie = data[offset];
    let check_byte = data[offset + 1];
    let expected = compute_header_check_byte(&data[..offset + 1]);
    if check_byte != expected {
        return Err(MdError::VpnInvalidHeaderCheck);
    }
    pkt.header_length = offset + 2;
    Ok(pkt)
}

#[derive(Debug, Clone, Copy)]
pub struct VpnBuildArgs<'a> {
    pub session_id: u8,
    pub packet_type: u8,
    pub session_cookie: u8,
    pub stream_id: u16,
    pub sequence_num: u16,
    pub fragment_id: u8,
    pub total_fragments: u8,
    pub compression_type: u8,
    pub payload: &'a [u8],
}

pub fn vpn_build_raw(opts: VpnBuildArgs<'_>) -> Result<Vec<u8>, MdError> {
    let flags = PACKET_FLAGS[opts.packet_type as usize];
    if (flags & PKT_FLAG_VALID) == 0 {
        return Err(MdError::VpnInvalidPacketType);
    }
    let header_len = header_raw_size(opts.packet_type);
    let mut raw = vec![0u8; header_len + opts.payload.len()];
    raw[0] = opts.session_id;
    raw[1] = opts.packet_type;
    let mut offset = 2usize;

    if (flags & PKT_FLAG_STREAM) != 0 {
        raw[offset..offset + 2].copy_from_slice(&opts.stream_id.to_be_bytes());
        offset += 2;
    }
    if (flags & PKT_FLAG_SEQUENCE) != 0 {
        raw[offset..offset + 2].copy_from_slice(&opts.sequence_num.to_be_bytes());
        offset += 2;
    }
    if (flags & PKT_FLAG_FRAGMENT) != 0 {
        raw[offset] = opts.fragment_id;
        raw[offset + 1] = opts.total_fragments;
        offset += 2;
    }
    if (flags & PKT_FLAG_COMPRESSION) != 0 {
        raw[offset] = opts.compression_type;
        offset += 1;
    }
    raw[offset] = opts.session_cookie;
    offset += 1;
    raw[offset] = compute_header_check_byte(&raw[..offset]);
    offset += 1;
    raw[offset..].copy_from_slice(opts.payload);
    Ok(raw)
}

pub fn vpn_build_raw_auto(opts: VpnBuildArgs<'_>, min_size: isize) -> Result<Vec<u8>, MdError> {
    let flags = PACKET_FLAGS[opts.packet_type as usize];
    let req_comp = normalize_comp_type(opts.compression_type);
    if req_comp == COMP_OFF
        || (flags & PKT_FLAG_COMPRESSION) == 0
        || opts.payload.is_empty()
    {
        return vpn_build_raw(VpnBuildArgs {
            compression_type: COMP_OFF,
            ..opts
        });
    }
    let (comp_payload, used_comp) = compress_payload(opts.payload, req_comp, min_size);
    vpn_build_raw(VpnBuildArgs {
        payload: &comp_payload,
        compression_type: used_comp,
        ..opts
    })
}

pub fn vpn_inflate_payload(mut pkt: VpnPacket) -> Result<VpnPacket, MdError> {
    if !pkt.has_compression_type || pkt.compression_type == COMP_OFF {
        return Ok(pkt);
    }
    let inflated = try_decompress_payload(&pkt.payload, pkt.compression_type)
        .ok_or(MdError::VpnInvalidCompressedPayload)?;
    pkt.payload = inflated;
    Ok(pkt)
}

#[inline]
pub fn is_packable_control_packet(packet_type: u8, payload_len: usize) -> bool {
    if payload_len != 0 {
        return false;
    }
    matches!(
        packet_type,
        PACKET_STREAM_DATA_ACK
            | PACKET_STREAM_DATA_NACK
            | PACKET_STREAM_SYN_ACK
            | PACKET_STREAM_CLOSE_WRITE_ACK
            | PACKET_STREAM_CLOSE_READ_ACK
            | PACKET_STREAM_RST_ACK
            | PACKET_SOCKS5_SYN_ACK
            | PACKET_STREAM_CONNECTED
            | PACKET_STREAM_CONNECTED_ACK
            | PACKET_STREAM_CONNECT_FAIL
            | PACKET_STREAM_CONNECT_FAIL_ACK
            | PACKET_SOCKS5_CONNECT_FAIL
            | PACKET_SOCKS5_RULESET_DENIED
            | PACKET_SOCKS5_NETWORK_UNREACHABLE
            | PACKET_SOCKS5_HOST_UNREACHABLE
            | PACKET_SOCKS5_CONNECTION_REFUSED
            | PACKET_SOCKS5_TTL_EXPIRED
            | PACKET_SOCKS5_COMMAND_UNSUPPORTED
            | PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED
            | PACKET_SOCKS5_AUTH_FAILED
            | PACKET_SOCKS5_UPSTREAM_UNAVAILABLE
            | PACKET_SOCKS5_CONNECTED
            | PACKET_SOCKS5_CONNECTED_ACK
            | PACKET_SOCKS5_CONNECT_FAIL_ACK
            | PACKET_SOCKS5_RULESET_DENIED_ACK
            | PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK
            | PACKET_SOCKS5_HOST_UNREACHABLE_ACK
            | PACKET_SOCKS5_CONNECTION_REFUSED_ACK
            | PACKET_SOCKS5_TTL_EXPIRED_ACK
            | PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK
            | PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK
            | PACKET_SOCKS5_AUTH_FAILED_ACK
            | PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK
            | PACKET_DNS_QUERY_REQ_ACK
            | PACKET_DNS_QUERY_RES_ACK
    )
}

// ============================================================================
// 5. dnsparser (Parser, Response Builders, Transport Codec)
// ============================================================================

pub const DNS_HEADER_SIZE: usize = 12;
const MAX_NAME_JUMPS: usize = 10;
const MAX_NAME_WIRE_LENGTH: usize = 255;
const MAX_LIKELY_QUESTIONS: u16 = 64;
const MAX_LIKELY_ANSWERS: u16 = 256;
const MAX_LIKELY_AUTHORITY: u16 = 256;
const MAX_LIKELY_ADDITIONAL: u16 = 256;

const DNS_RECORD_TYPE_TXT: u16 = 16;
const DNS_RECORD_TYPE_OPT: u16 = 41;
const DNSQ_CLASS_IN: u16 = 1;

pub const DNSR_CODE_NO_ERROR: u8 = 0;
pub const DNSR_CODE_FORMAT_ERROR: u8 = 1;
pub const DNSR_CODE_SERVER_FAILURE: u8 = 2;
pub const DNSR_CODE_NAME_ERROR: u8 = 3;
pub const DNSR_CODE_NOT_IMPLEMENTED: u8 = 4;
pub const DNSR_CODE_REFUSED: u8 = 5;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_TXT_ANSWER_PAYLOAD: usize = 255;
const MAX_TXT_ENCODED_CHUNK: usize = 191;

static DNS_ID_COUNTER: AtomicU32 = AtomicU32::new(0);
static DNS_ID_INIT: Once = Once::new();

fn next_dns_request_id() -> u16 {
    DNS_ID_INIT.call_once(|| {
        let mut seed = [0u8; 4];
        if getrandom::getrandom(&mut seed).is_ok() {
            DNS_ID_COUNTER.store(u32::from_be_bytes(seed), Ordering::Relaxed);
        }
    });
    DNS_ID_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u16
}

#[derive(Debug, Clone, Copy)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qr: u8,
    pub opcode: u8,
    pub aa: u8,
    pub tc: u8,
    pub rd: u8,
    pub ra: u8,
    pub z: u8,
    pub rcode: u8,
    pub qd_count: u16,
    pub an_count: u16,
    pub ns_count: u16,
    pub ar_count: u16,
}

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub name: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct DnsResourceRecord {
    pub name: Vec<u8>,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdlen: u16,
    pub rdata_offset: usize,
    pub rdata_len: usize,
}

#[derive(Debug, Clone)]
pub struct DnsLitePacket {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub question_end_offset: usize,
}

#[derive(Debug, Clone)]
pub struct DnsFullPacket {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsResourceRecord>,
    pub authorities: Vec<DnsResourceRecord>,
    pub additional: Vec<DnsResourceRecord>,
}

#[inline]
pub fn parse_dns_header(data: &[u8]) -> DnsHeader {
    let flags = u16::from_be_bytes([data[2], data[3]]);
    DnsHeader {
        id: u16::from_be_bytes([data[0], data[1]]),
        flags,
        qr: ((flags >> 15) & 0x1) as u8,
        opcode: ((flags >> 11) & 0xF) as u8,
        aa: ((flags >> 10) & 0x1) as u8,
        tc: ((flags >> 9) & 0x1) as u8,
        rd: ((flags >> 8) & 0x1) as u8,
        ra: ((flags >> 7) & 0x1) as u8,
        z: ((flags >> 4) & 0x7) as u8,
        rcode: (flags & 0xF) as u8,
        qd_count: u16::from_be_bytes([data[4], data[5]]),
        an_count: u16::from_be_bytes([data[6], data[7]]),
        ns_count: u16::from_be_bytes([data[8], data[9]]),
        ar_count: u16::from_be_bytes([data[10], data[11]]),
    }
}

#[inline]
pub fn is_likely_dns_message_header(h: &DnsHeader) -> bool {
    if (h.qr == 0 && h.qd_count == 0) || h.qd_count > MAX_LIKELY_QUESTIONS {
        return false;
    }
    if h.opcode > 6 {
        return false;
    }
    if (h.flags & 0x0040) != 0 {
        return false;
    }
    if h.an_count > MAX_LIKELY_ANSWERS
        || h.ns_count > MAX_LIKELY_AUTHORITY
        || h.ar_count > MAX_LIKELY_ADDITIONAL
    {
        return false;
    }
    true
}

#[inline]
pub fn is_likely_dns_request_header(h: &DnsHeader) -> bool {
    if h.qr != 0 || h.qd_count == 0 {
        return false;
    }
    is_likely_dns_message_header(h)
}

fn walk_name(
    data: &[u8],
    mut offset: usize,
    mut out: Option<&mut Vec<u8>>,
) -> Result<(usize, bool), MdError> {
    let data_len = data.len();
    if offset >= data_len {
        return Err(MdError::DnsInvalidName);
    }
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut next_offset = offset;
    let mut has_label = false;
    let mut wire_len = 1usize;

    loop {
        if offset >= data_len {
            return Err(MdError::DnsInvalidName);
        }
        let length = data[offset] as usize;
        if length == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            return Ok((next_offset, has_label));
        }
        if length >= 192 {
            if offset + 1 >= data_len || jumps >= MAX_NAME_JUMPS {
                return Err(MdError::DnsInvalidName);
            }
            let ptr = (u16::from_be_bytes([data[offset], data[offset + 1]]) & 0x3FFF) as usize;
            if ptr < DNS_HEADER_SIZE || ptr >= offset || ptr >= data_len {
                return Err(MdError::DnsInvalidName);
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if length > 63 {
            return Err(MdError::DnsInvalidName);
        }
        if wire_len + length + 1 > MAX_NAME_WIRE_LENGTH {
            return Err(MdError::DnsInvalidName);
        }
        wire_len += length + 1;

        offset += 1;
        let end = offset + length;
        if end > data_len {
            return Err(MdError::DnsInvalidName);
        }
        if let Some(buf) = out.as_deref_mut() {
            if has_label {
                buf.push(b'.');
            }
            for &ch in &data[offset..end] {
                buf.push(if ch.is_ascii_uppercase() {
                    ch + (b'a' - b'A')
                } else {
                    ch
                });
            }
        }
        has_label = true;
        offset = end;
        if !jumped {
            next_offset = offset;
        }
    }
}

fn parse_name(data: &[u8], offset: usize) -> Result<(Vec<u8>, usize), MdError> {
    let mut name = Vec::with_capacity(64);
    let (next_offset, has_label) = walk_name(data, offset, Some(&mut name))?;
    if !has_label {
        return Ok((vec![b'.'], next_offset));
    }
    Ok((name, next_offset))
}

#[inline]
fn skip_dns_name(data: &[u8], offset: usize) -> Result<usize, MdError> {
    let (next_offset, _) = walk_name(data, offset, None)?;
    Ok(next_offset)
}

fn skip_questions(data: &[u8], mut offset: usize, count: usize) -> Result<usize, MdError> {
    for _ in 0..count {
        let next_offset = skip_dns_name(data, offset).map_err(|_| MdError::DnsInvalidQuestion)?;
        if next_offset + 4 > data.len() {
            return Err(MdError::DnsInvalidQuestion);
        }
        offset = next_offset + 4;
    }
    Ok(offset)
}

fn skip_resource_records(data: &[u8], mut offset: usize, count: usize) -> Result<usize, MdError> {
    for _ in 0..count {
        let next_offset = skip_dns_name(data, offset).map_err(|_| MdError::DnsInvalidAnswer)?;
        if next_offset + 10 > data.len() {
            return Err(MdError::DnsInvalidAnswer);
        }
        let rdlen = u16::from_be_bytes([data[next_offset + 8], data[next_offset + 9]]) as usize;
        let record_end = next_offset + 10 + rdlen;
        if record_end > data.len() {
            return Err(MdError::DnsInvalidAnswer);
        }
        offset = record_end;
    }
    Ok(offset)
}

fn parse_questions(
    data: &[u8],
    mut offset: usize,
    count: usize,
) -> Result<(Vec<DnsQuestion>, usize), MdError> {
    if count == 0 {
        return Ok((Vec::new(), offset));
    }
    let mut questions = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let (name, next_offset) =
            parse_name(data, offset).map_err(|_| MdError::DnsInvalidQuestion)?;
        offset = next_offset;
        if offset + 4 > data.len() {
            return Err(MdError::DnsInvalidQuestion);
        }
        questions.push(DnsQuestion {
            name,
            qtype: u16::from_be_bytes([data[offset], data[offset + 1]]),
            qclass: u16::from_be_bytes([data[offset + 2], data[offset + 3]]),
        });
        offset += 4;
    }
    Ok((questions, offset))
}

fn parse_resource_records(
    data: &[u8],
    mut offset: usize,
    count: usize,
) -> Result<(Vec<DnsResourceRecord>, usize), MdError> {
    if count == 0 {
        return Ok((Vec::new(), offset));
    }
    let mut records = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let (name, next_offset) =
            parse_name(data, offset).map_err(|_| MdError::DnsInvalidAnswer)?;
        offset = next_offset;
        if offset + 10 > data.len() {
            return Err(MdError::DnsInvalidAnswer);
        }
        let rtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let rclass = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let ttl = u32::from_be_bytes([
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([data[offset + 8], data[offset + 9]]);
        offset += 10;
        let end = offset + (rdlen as usize);
        if end > data.len() {
            return Err(MdError::DnsInvalidAnswer);
        }
        records.push(DnsResourceRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdlen,
            rdata_offset: offset,
            rdata_len: rdlen as usize,
        });
        offset = end;
    }
    Ok((records, offset))
}

fn parse_packet_lite_with_header(data: &[u8], header: DnsHeader) -> Result<DnsLitePacket, MdError> {
    if header.qd_count == 0 {
        return Ok(DnsLitePacket {
            header,
            questions: Vec::new(),
            question_end_offset: DNS_HEADER_SIZE,
        });
    }
    let (questions, offset) = parse_questions(data, DNS_HEADER_SIZE, header.qd_count as usize)
        .map_err(|_| MdError::DnsInvalidQuestion)?;
    Ok(DnsLitePacket {
        header,
        questions,
        question_end_offset: offset,
    })
}

pub fn parse_packet_lite(data: &[u8]) -> Result<DnsLitePacket, MdError> {
    if data.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(data);
    parse_packet_lite_with_header(data, header)
}

pub fn parse_dns_request_lite(data: &[u8]) -> Result<DnsLitePacket, MdError> {
    if data.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(data);
    if !is_likely_dns_request_header(&header) {
        return Err(MdError::DnsNotDnsRequest);
    }
    parse_packet_lite_with_header(data, header)
}

pub fn parse_dns_datagram_lite(data: &[u8]) -> Result<DnsLitePacket, MdError> {
    if data.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(data);
    if !is_likely_dns_message_header(&header) {
        return Err(MdError::DnsNotDnsMessage);
    }
    let mut offset = skip_questions(data, DNS_HEADER_SIZE, header.qd_count as usize)?;
    offset = skip_resource_records(data, offset, header.an_count as usize)?;
    offset = skip_resource_records(data, offset, header.ns_count as usize)?;
    offset = skip_resource_records(data, offset, header.ar_count as usize)?;
    if offset != data.len() {
        return Err(MdError::DnsNotDnsMessage);
    }
    parse_packet_lite_with_header(data, header)
}

pub fn parse_dns_packet(data: &[u8]) -> Result<DnsFullPacket, MdError> {
    if data.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(data);
    let (questions, offset) = parse_questions(data, DNS_HEADER_SIZE, header.qd_count as usize)?;
    let (answers, offset) = parse_resource_records(data, offset, header.an_count as usize)?;
    let (authorities, offset) = parse_resource_records(data, offset, header.ns_count as usize)?;
    let (additional, _) = parse_resource_records(data, offset, header.ar_count as usize)?;
    Ok(DnsFullPacket {
        header,
        questions,
        answers,
        authorities,
        additional,
    })
}

// --- DNS Response Builders ---

#[inline]
pub fn build_response_flags(request_flags: u16, rcode: u8) -> u16 {
    const FLAG_QR: u16 = 1 << 15;
    const FLAG_AA: u16 = 1 << 10;
    const FLAG_TC: u16 = 1 << 9;
    const FLAG_RD: u16 = 1 << 8;
    const FLAG_RA: u16 = 1 << 7;
    const FLAG_CD: u16 = 1 << 4;
    const OPCODE_MASK: u16 = 0x7800;

    let mut flags = FLAG_QR | FLAG_RA | (request_flags & OPCODE_MASK) | ((rcode & 0x0F) as u16);
    if (request_flags & FLAG_RD) != 0 {
        flags |= FLAG_RD;
    }
    if (request_flags & FLAG_CD) != 0 {
        flags |= FLAG_CD;
    }
    flags &= !(FLAG_AA | FLAG_TC);
    flags
}

#[inline]
pub fn build_authoritative_response_flags(request_flags: u16, rcode: u8) -> u16 {
    const FLAG_QR: u16 = 1 << 15;
    const FLAG_AA: u16 = 1 << 10;
    const FLAG_TC: u16 = 1 << 9;
    const FLAG_RD: u16 = 1 << 8;
    const FLAG_RA: u16 = 1 << 7;
    const FLAG_CD: u16 = 1 << 4;
    const OPCODE_MASK: u16 = 0x7800;

    let mut flags = FLAG_QR | FLAG_AA | (request_flags & OPCODE_MASK) | ((rcode & 0x0F) as u16);
    if (request_flags & FLAG_RD) != 0 {
        flags |= FLAG_RD;
    }
    if (request_flags & FLAG_CD) != 0 {
        flags |= FLAG_CD;
    }
    flags &= !(FLAG_RA | FLAG_TC);
    flags
}

fn find_first_opt_record_in_additional(data: &[u8], mut offset: usize, count: usize) -> (usize, usize) {
    for _ in 0..count {
        let record_start = offset;
        let Ok(next_offset) = skip_dns_name(data, offset) else {
            return (0, 0);
        };
        if next_offset + 10 > data.len() {
            return (0, 0);
        }
        let record_type = u16::from_be_bytes([data[next_offset], data[next_offset + 1]]);
        let rdlen = u16::from_be_bytes([data[next_offset + 8], data[next_offset + 9]]) as usize;
        let record_end = next_offset + 10 + rdlen;
        if record_end > data.len() {
            return (0, 0);
        }
        if record_type == DNS_RECORD_TYPE_OPT {
            return (record_start, record_end - record_start);
        }
        offset = record_end;
    }
    (0, 0)
}

fn find_opt_record_range(request: &[u8], header: &DnsHeader, question_end_offset: usize) -> (usize, usize) {
    if header.ar_count == 0
        || question_end_offset < DNS_HEADER_SIZE
        || question_end_offset > request.len()
    {
        return (0, 0);
    }
    let mut offset = question_end_offset;
    if header.an_count > 0 {
        let Ok(next) = skip_resource_records(request, offset, header.an_count as usize) else {
            return (0, 0);
        };
        offset = next;
    }
    if header.ns_count > 0 {
        let Ok(next) = skip_resource_records(request, offset, header.ns_count as usize) else {
            return (0, 0);
        };
        offset = next;
    }
    find_first_opt_record_in_additional(request, offset, header.ar_count as usize)
}

pub fn build_response_with_rcode(request: &[u8], rcode: u8) -> Result<Vec<u8>, MdError> {
    if request.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(request);
    if !is_likely_dns_request_header(&header) {
        return Err(MdError::DnsNotDnsRequest);
    }

    let (question_end_offset, question_len, question_count) =
        match skip_questions(request, DNS_HEADER_SIZE, header.qd_count as usize) {
            Ok(end) if end >= DNS_HEADER_SIZE && end <= request.len() => {
                (end, end - DNS_HEADER_SIZE, header.qd_count)
            }
            _ => (0usize, 0usize, 0u16),
        };

    let (opt_start, opt_len) = find_opt_record_range(request, &header, question_end_offset);
    let ar_count: u16 = if opt_len > 0 { 1 } else { 0 };

    let mut response = vec![0u8; DNS_HEADER_SIZE + question_len + opt_len];
    response[0..2].copy_from_slice(&header.id.to_be_bytes());
    response[2..4].copy_from_slice(&build_response_flags(header.flags, rcode).to_be_bytes());
    response[4..6].copy_from_slice(&question_count.to_be_bytes());
    response[10..12].copy_from_slice(&ar_count.to_be_bytes());

    if question_len > 0 {
        response[DNS_HEADER_SIZE..DNS_HEADER_SIZE + question_len]
            .copy_from_slice(&request[DNS_HEADER_SIZE..question_end_offset]);
    }
    if opt_len > 0 {
        response[DNS_HEADER_SIZE + question_len..]
            .copy_from_slice(&request[opt_start..opt_start + opt_len]);
    }
    Ok(response)
}

pub fn build_response_from_lite(
    request: &[u8],
    header: &DnsHeader,
    question_end_offset: isize,
    rcode: u8,
    authoritative: bool,
) -> Result<Vec<u8>, MdError> {
    if request.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    if !is_likely_dns_request_header(header) {
        return Err(MdError::DnsNotDnsRequest);
    }
    let flags = if authoritative {
        build_authoritative_response_flags(header.flags, rcode)
    } else {
        build_response_flags(header.flags, rcode)
    };

    let q_end_valid = question_end_offset >= (DNS_HEADER_SIZE as isize)
        && (question_end_offset as usize) <= request.len();
    let (opt_start, opt_len) = if q_end_valid {
        find_opt_record_range(request, header, question_end_offset as usize)
    } else {
        (0, 0)
    };
    let question_len = if q_end_valid {
        (question_end_offset as usize) - DNS_HEADER_SIZE
    } else {
        0
    };
    let ar_count: u16 = if opt_len > 0 { 1 } else { 0 };

    let mut response = vec![0u8; DNS_HEADER_SIZE + question_len + opt_len];
    response[0..2].copy_from_slice(&header.id.to_be_bytes());
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[4..6].copy_from_slice(&header.qd_count.to_be_bytes());
    response[10..12].copy_from_slice(&ar_count.to_be_bytes());

    if question_len > 0 {
        response[DNS_HEADER_SIZE..DNS_HEADER_SIZE + question_len]
            .copy_from_slice(&request[DNS_HEADER_SIZE..(question_end_offset as usize)]);
    }
    if opt_len > 0 {
        response[DNS_HEADER_SIZE + question_len..]
            .copy_from_slice(&request[opt_start..opt_start + opt_len]);
    }
    Ok(response)
}

// --- DNS Transport Builders & Extractors ---

#[inline]
fn trim_dns_space(raw: &[u8]) -> &[u8] {
    go_trim_space(raw)
}

pub fn encode_dns_name_strict(raw_name: &[u8]) -> Result<Vec<u8>, MdError> {
    let name = go_trim_dot_suffix(trim_dns_space(raw_name));
    if name.is_empty() {
        return Ok(vec![0]);
    }
    if name.len() > MAX_DNS_NAME_LEN {
        return Err(MdError::DnsInvalidName);
    }
    let mut encoded = Vec::with_capacity(name.len() + 2);
    let mut label_start = 0usize;
    for i in 0..=name.len() {
        if i < name.len() && name[i] != b'.' {
            continue;
        }
        let label_len = i - label_start;
        if label_len == 0 || label_len > MAX_DNS_LABEL_LEN {
            return Err(MdError::DnsInvalidName);
        }
        encoded.push(label_len as u8);
        encoded.extend_from_slice(&name[label_start..i]);
        label_start = i + 1;
    }
    encoded.push(0);
    Ok(encoded)
}

pub fn prepare_tunnel_domain_qname(domain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let trimmed = trim_dns_space(domain);
    let mut normalized = Vec::with_capacity(trimmed.len());
    if let Ok(s) = std::str::from_utf8(trimmed) {
        normalized.extend_from_slice(s.to_lowercase().as_bytes());
    } else {
        for &b in trimmed {
            normalized.push(if b.is_ascii_uppercase() {
                b + (b'a' - b'A')
            } else {
                b
            });
        }
    }
    if normalized.ends_with(b".") {
        normalized.pop();
    }
    if normalized.is_empty() {
        return Err(MdError::DnsInvalidName);
    }
    let qname = encode_dns_name_strict(&normalized)?;
    Ok((normalized, qname))
}

#[inline]
pub fn encoded_qname_len(encoded_chars: usize, domain_len: usize) -> usize {
    if encoded_chars == 0 {
        return domain_len;
    }
    let label_splits = (encoded_chars - 1) / MAX_DNS_LABEL_LEN;
    encoded_chars + label_splits + 1 + domain_len
}

pub fn calculate_max_encoded_qname_chars(domain: &[u8]) -> usize {
    let mut d = trim_dns_space(domain);
    if let Some(s) = d.strip_suffix(b".") {
        d = s;
    }
    if d.is_empty() {
        return MAX_DNS_NAME_LEN;
    }
    let domain_len = d.len();
    let mut low = 0isize;
    let mut high = MAX_DNS_NAME_LEN as isize;
    let mut best = 0usize;
    while low <= high {
        let mid = ((low + high) / 2) as usize;
        if encoded_qname_len(mid, domain_len) <= MAX_DNS_NAME_LEN {
            best = mid;
            low = (mid as isize) + 1;
        } else {
            high = (mid as isize) - 1;
        }
    }
    best
}

fn build_question_packet_from_qname(qname: &[u8], qtype: u16, edns_udp_size: u16) -> Vec<u8> {
    let request_id = next_dns_request_id();
    let (ar_count, opt_len) = if edns_udp_size > 0 { (1u16, 11usize) } else { (0u16, 0usize) };
    let mut packet = vec![0u8; DNS_HEADER_SIZE + qname.len() + 4 + opt_len];
    packet[0..2].copy_from_slice(&request_id.to_be_bytes());
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    packet[10..12].copy_from_slice(&ar_count.to_be_bytes());

    let mut offset = DNS_HEADER_SIZE;
    packet[offset..offset + qname.len()].copy_from_slice(qname);
    offset += qname.len();
    packet[offset..offset + 2].copy_from_slice(&qtype.to_be_bytes());
    packet[offset + 2..offset + 4].copy_from_slice(&DNSQ_CLASS_IN.to_be_bytes());
    offset += 4;

    if edns_udp_size > 0 {
        packet[offset] = 0;
        packet[offset + 1..offset + 3].copy_from_slice(&DNS_RECORD_TYPE_OPT.to_be_bytes());
        packet[offset + 3..offset + 5].copy_from_slice(&edns_udp_size.to_be_bytes());
    }
    packet
}

pub fn build_txt_question_packet(
    name: &[u8],
    qtype: u16,
    edns_udp_size: u16,
) -> Result<Vec<u8>, MdError> {
    let qname = encode_dns_name_strict(name)?;
    Ok(build_question_packet_from_qname(&qname, qtype, edns_udp_size))
}

pub fn build_tunnel_txt_question_packet_prepared(
    normalized_domain: &[u8],
    domain_qname: &[u8],
    encoded_frame: &[u8],
    qtype: u16,
    edns_udp_size: u16,
) -> Result<Vec<u8>, MdError> {
    if normalized_domain.is_empty() || domain_qname.is_empty() {
        return Err(MdError::DnsInvalidName);
    }
    if encoded_frame.is_empty() {
        return Ok(build_question_packet_from_qname(
            domain_qname,
            qtype,
            edns_udp_size,
        ));
    }
    if encoded_qname_len(encoded_frame.len(), normalized_domain.len()) > MAX_DNS_NAME_LEN {
        return Err(MdError::DnsInvalidName);
    }

    let label_count = encoded_frame.len().div_ceil(MAX_DNS_LABEL_LEN);
    let qname_len = encoded_frame.len() + label_count + domain_qname.len();
    let (ar_count, opt_len) = if edns_udp_size > 0 { (1u16, 11usize) } else { (0u16, 0usize) };

    let mut packet = vec![0u8; DNS_HEADER_SIZE + qname_len + 4 + opt_len];
    packet[0..2].copy_from_slice(&next_dns_request_id().to_be_bytes());
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    packet[10..12].copy_from_slice(&ar_count.to_be_bytes());

    let mut offset = DNS_HEADER_SIZE;
    let mut start = 0usize;
    while start < encoded_frame.len() {
        let end = (start + MAX_DNS_LABEL_LEN).min(encoded_frame.len());
        packet[offset] = (end - start) as u8;
        offset += 1;
        packet[offset..offset + (end - start)].copy_from_slice(&encoded_frame[start..end]);
        offset += end - start;
        start = end;
    }
    packet[offset..offset + domain_qname.len()].copy_from_slice(domain_qname);
    offset += domain_qname.len();
    packet[offset..offset + 2].copy_from_slice(&qtype.to_be_bytes());
    packet[offset + 2..offset + 4].copy_from_slice(&DNSQ_CLASS_IN.to_be_bytes());
    offset += 4;

    if edns_udp_size > 0 {
        packet[offset] = 0;
        packet[offset + 1..offset + 3].copy_from_slice(&DNS_RECORD_TYPE_OPT.to_be_bytes());
        packet[offset + 3..offset + 5].copy_from_slice(&edns_udp_size.to_be_bytes());
    }
    Ok(packet)
}

fn same_dns_name(mut a: &[u8], mut b: &[u8]) -> bool {
    if let Some(s) = a.strip_suffix(b".") {
        a = s;
    }
    if let Some(s) = b.strip_suffix(b".") {
        b = s;
    }
    a.eq_ignore_ascii_case(b)
}

fn response_answer_name_bytes(question_packet: &[u8], answer_name: &[u8]) -> Result<Vec<u8>, MdError> {
    if question_packet.len() >= DNS_HEADER_SIZE {
        let header = parse_dns_header(question_packet);
        if header.qd_count > 0
            && let Ok((parsed_name, next_offset)) = parse_name(question_packet, DNS_HEADER_SIZE)
            && next_offset > DNS_HEADER_SIZE
            && next_offset <= question_packet.len()
            && same_dns_name(&parsed_name, answer_name)
        {
            return Ok(question_packet[DNS_HEADER_SIZE..next_offset].to_vec());
        }
    }
    encode_dns_name_strict(answer_name)
}

/// The first question's name as received and as parsed (lower-cased), when it parses.
pub fn first_question_name(packet: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if packet.len() < DNS_HEADER_SIZE {
        return None;
    }
    let header = parse_dns_header(packet);
    if header.qd_count == 0 {
        return None;
    }
    let (parsed, next) = parse_name(packet, DNS_HEADER_SIZE).ok()?;
    if next <= DNS_HEADER_SIZE || next > packet.len() {
        return None;
    }
    Some((packet[DNS_HEADER_SIZE..next].to_vec(), parsed))
}

pub fn build_txt_response_packet(
    question_packet: &[u8],
    answer_name: &[u8],
    answer_payloads: &[&[u8]],
) -> Result<Vec<u8>, MdError> {
    if question_packet.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let name_bytes = response_answer_name_bytes(question_packet, answer_name)?;
    build_txt_response_packet_named(question_packet, &name_bytes, answer_payloads)
}

/// `BuildTXTResponsePacket` with the owner name already chosen (raw question name or encoded).
pub fn build_txt_response_packet_named(
    question_packet: &[u8],
    name_bytes: &[u8],
    answer_payloads: &[&[u8]],
) -> Result<Vec<u8>, MdError> {
    if question_packet.len() < DNS_HEADER_SIZE {
        return Err(MdError::DnsPacketTooShort);
    }
    let header = parse_dns_header(question_packet);
    let (question_bytes, question_count, question_end_offset) = if header.qd_count == 0 {
        (&[][..], 0u16, DNS_HEADER_SIZE)
    } else {
        match skip_questions(question_packet, DNS_HEADER_SIZE, header.qd_count as usize) {
            Ok(offset) => (
                &question_packet[DNS_HEADER_SIZE..offset],
                header.qd_count,
                offset,
            ),
            Err(_) => (&[][..], 0u16, 0usize),
        }
    };
    let (opt_start, opt_len) = find_opt_record_range(question_packet, &header, question_end_offset);

    let first_answer_name_offset = DNS_HEADER_SIZE + question_bytes.len();
    let use_compression = answer_payloads.len() > 1;
    let mut answer_len = 0usize;
    for (i, payload) in answer_payloads.iter().enumerate() {
        let name_len = if use_compression && i > 0 && first_answer_name_offset <= 0x3FFF {
            2
        } else {
            name_bytes.len()
        };
        answer_len += name_len + 10 + payload.len();
    }

    let ar_count: u16 = if opt_len > 0 { 1 } else { 0 };
    let mut response = vec![0u8; DNS_HEADER_SIZE + question_bytes.len() + answer_len + opt_len];
    response[0..2].copy_from_slice(&header.id.to_be_bytes());
    response[2..4]
        .copy_from_slice(&build_response_flags(header.flags, DNSR_CODE_NO_ERROR).to_be_bytes());
    response[4..6].copy_from_slice(&question_count.to_be_bytes());
    response[6..8].copy_from_slice(&(answer_payloads.len() as u16).to_be_bytes());
    response[10..12].copy_from_slice(&ar_count.to_be_bytes());

    let mut offset = DNS_HEADER_SIZE;
    response[offset..offset + question_bytes.len()].copy_from_slice(question_bytes);
    offset += question_bytes.len();

    for (i, payload) in answer_payloads.iter().enumerate() {
        if use_compression && i > 0 && first_answer_name_offset <= 0x3FFF {
            let ptr = (0xC000u16) | (first_answer_name_offset as u16);
            response[offset..offset + 2].copy_from_slice(&ptr.to_be_bytes());
            offset += 2;
        } else {
            response[offset..offset + name_bytes.len()].copy_from_slice(name_bytes);
            offset += name_bytes.len();
        }
        response[offset..offset + 2].copy_from_slice(&DNS_RECORD_TYPE_TXT.to_be_bytes());
        response[offset + 2..offset + 4].copy_from_slice(&DNSQ_CLASS_IN.to_be_bytes());
        response[offset + 4..offset + 8].copy_from_slice(&0u32.to_be_bytes());
        response[offset + 8..offset + 10].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        offset += 10;
        response[offset..offset + payload.len()].copy_from_slice(payload);
        offset += payload.len();
    }

    if opt_len > 0 {
        response[offset..offset + opt_len]
            .copy_from_slice(&question_packet[opt_start..opt_start + opt_len]);
    }
    Ok(response)
}

fn append_length_prefixed_txt(data: &[u8]) -> Vec<u8> {
    if data.len() <= 255 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(data.len() as u8);
        out.extend_from_slice(data);
        return out;
    }
    let parts = 1 + (data.len() - 1) / 255;
    let mut out = Vec::with_capacity(data.len() + parts);
    let mut start = 0usize;
    while start < data.len() {
        let end = (start + 255).min(data.len());
        out.push((end - start) as u8);
        out.extend_from_slice(&data[start..end]);
        start = end;
    }
    out
}

fn append_length_prefixed_base64_txt(data: &[u8]) -> Vec<u8> {
    let encoded_len = encoded_raw_base64_len(data.len());
    let mut out = vec![0u8; 1 + encoded_len];
    out[0] = encoded_len as u8;
    if !data.is_empty() {
        let _ = STANDARD_NO_PAD.encode_slice(data, &mut out[1..]);
    }
    out
}

fn build_txt_answer_chunk(data: &[u8], base_encode: bool) -> Vec<u8> {
    if !base_encode {
        append_length_prefixed_txt(data)
    } else {
        append_length_prefixed_base64_txt(data)
    }
}

pub fn build_txt_answer_chunks(raw_frame: &[u8], base_encode: bool) -> Result<Vec<Vec<u8>>, MdError> {
    let max_chunk = if base_encode {
        MAX_TXT_ENCODED_CHUNK
    } else {
        MAX_TXT_ANSWER_PAYLOAD
    };
    if raw_frame.is_empty() {
        return Ok(vec![append_length_prefixed_txt(&[])]);
    }
    if raw_frame.len() <= max_chunk {
        return Ok(vec![build_txt_answer_chunk(raw_frame, base_encode)]);
    }
    let Ok(header) = vpn_parse_at_offset(raw_frame, 0) else {
        return Ok(vec![build_txt_answer_chunk(raw_frame, base_encode)]);
    };

    let header_len = header.header_length;
    let max_chunk0_data = max_chunk.saturating_sub(2 + header_len);
    let max_chunk_n_data = max_chunk - 1;
    let mut total_chunks = 1usize;
    if header.payload.len() > max_chunk0_data {
        let remaining = header.payload.len() - max_chunk0_data;
        total_chunks += remaining.div_ceil(max_chunk_n_data);
    }
    if total_chunks > 255 {
        return Err(MdError::DnsTxtAnswerTooLarge);
    }

    let mut chunks = Vec::with_capacity(total_chunks);
    let chunk0_data_len = max_chunk0_data.min(header.payload.len());
    let mut raw_chunk0 = Vec::with_capacity(2 + header_len + chunk0_data_len);
    raw_chunk0.push(0x00);
    raw_chunk0.push(total_chunks as u8);
    raw_chunk0.extend_from_slice(&raw_frame[..header_len]);
    raw_chunk0.extend_from_slice(&header.payload[..chunk0_data_len]);

    if !base_encode {
        chunks.push(append_length_prefixed_txt(&raw_chunk0));
        let mut cursor = max_chunk0_data;
        let mut chunk_id = 1u8;
        while cursor < header.payload.len() {
            let end = (cursor + max_chunk_n_data).min(header.payload.len());
            let slice = &header.payload[cursor..end];
            let mut out = Vec::with_capacity(2 + slice.len());
            out.push((1 + slice.len()) as u8);
            out.push(chunk_id);
            out.extend_from_slice(slice);
            chunks.push(out);
            cursor = end;
            chunk_id = chunk_id.wrapping_add(1);
        }
    } else {
        chunks.push(append_length_prefixed_base64_txt(&raw_chunk0));
        let mut raw_chunk = Vec::with_capacity(1 + max_chunk_n_data);
        let mut cursor = max_chunk0_data;
        let mut chunk_id = 1u8;
        while cursor < header.payload.len() {
            let end = (cursor + max_chunk_n_data).min(header.payload.len());
            raw_chunk.clear();
            raw_chunk.push(chunk_id);
            raw_chunk.extend_from_slice(&header.payload[cursor..end]);
            chunks.push(append_length_prefixed_base64_txt(&raw_chunk));
            cursor = end;
            chunk_id = chunk_id.wrapping_add(1);
        }
    }

    Ok(chunks)
}

pub fn build_vpn_response_packet(
    question_packet: &[u8],
    answer_name: &[u8],
    opts: VpnBuildArgs<'_>,
    base_encode: bool,
) -> Result<Vec<u8>, MdError> {
    let raw_frame = vpn_build_raw_auto(opts, DEFAULT_MIN_COMP_SIZE as isize)?;
    let chunks = build_txt_answer_chunks(&raw_frame, base_encode)?;
    let refs: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
    build_txt_response_packet(question_packet, answer_name, &refs)
}

fn extract_txt_bytes(rdata: &[u8]) -> Vec<u8> {
    if rdata.is_empty() {
        return Vec::new();
    }
    if (rdata[0] as usize) + 1 == rdata.len() {
        return rdata[1..].to_vec();
    }
    let mut total_len = 0usize;
    let mut offset = 0usize;
    while offset < rdata.len() {
        let size = rdata[offset] as usize;
        offset += 1;
        if size == 0 {
            continue;
        }
        if offset + size > rdata.len() {
            total_len += rdata.len() - offset;
            break;
        }
        total_len += size;
        offset += size;
    }
    if total_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(total_len);
    let mut offset = 0usize;
    while offset < rdata.len() {
        let size = rdata[offset] as usize;
        offset += 1;
        if size == 0 {
            continue;
        }
        if offset + size > rdata.len() {
            out.extend_from_slice(&rdata[offset..]);
            break;
        }
        out.extend_from_slice(&rdata[offset..offset + size]);
        offset += size;
    }
    out
}

pub fn extract_vpn_response(packet: &[u8], base_encoded: bool) -> Result<VpnPacket, MdError> {
    let parsed = parse_dns_packet(packet)?;
    let mut raw_answers: Vec<Vec<u8>> = Vec::with_capacity(parsed.answers.len());
    for ans in &parsed.answers {
        if ans.rtype != DNS_RECORD_TYPE_TXT {
            continue;
        }
        let rdata = &packet[ans.rdata_offset..ans.rdata_offset + ans.rdata_len];
        let raw = extract_txt_bytes(rdata);
        if raw.is_empty() {
            continue;
        }
        raw_answers.push(raw);
    }
    if raw_answers.is_empty() {
        return Err(MdError::DnsTxtAnswerMissing);
    }

    if raw_answers.len() == 1 {
        let raw = if base_encoded {
            decode_raw_base64(&raw_answers[0])?
        } else {
            raw_answers.pop().unwrap()
        };
        let pkt = vpn_parse_at_offset(&raw, 0)?;
        return vpn_inflate_payload(pkt);
    }

    let mut chunks: Vec<Vec<u8>> = (0..256).map(|_| Vec::new()).collect();
    let mut seen = [false; 256];
    let mut total_expected = 0usize;
    let mut seen_chunks = 0usize;
    let mut header_pkt: Option<VpnPacket> = None;

    for raw_item in raw_answers {
        let raw = if base_encoded {
            decode_raw_base64(&raw_item)?
        } else {
            raw_item
        };
        if raw.is_empty() {
            continue;
        }
        if raw[0] == 0x00 {
            if raw.len() < 3 {
                return Err(MdError::DnsTxtAnswerMalformed);
            }
            total_expected = raw[1] as usize;
            if total_expected == 0 || total_expected > 256 {
                return Err(MdError::DnsTxtAnswerMalformed);
            }
            let parsed_hdr = vpn_parse_at_offset(&raw, 2)?;
            if !seen[0] {
                seen[0] = true;
                seen_chunks += 1;
            }
            chunks[0] = parsed_hdr.payload.clone();
            header_pkt = Some(parsed_hdr);
            continue;
        }
        let chunk_id = raw[0] as usize;
        if chunk_id >= 256 {
            return Err(MdError::DnsTxtAnswerMalformed);
        }
        if !seen[chunk_id] {
            seen[chunk_id] = true;
            seen_chunks += 1;
        }
        chunks[chunk_id] = raw[1..].to_vec();
    }

    let Some(mut header) = header_pkt else {
        return Err(MdError::DnsTxtAnswerMalformed);
    };
    if total_expected == 0 || seen_chunks != total_expected {
        return Err(MdError::DnsTxtAnswerMalformed);
    }
    for &flag in seen.iter().take(total_expected) {
        if !flag {
            return Err(MdError::DnsTxtAnswerMalformed);
        }
    }
    for &flag in seen.iter().skip(total_expected) {
        if flag {
            return Err(MdError::DnsTxtAnswerMalformed);
        }
    }

    let payload_len: usize = chunks[..total_expected].iter().map(|c| c.len()).sum();
    let mut payload = Vec::with_capacity(payload_len);
    for c in &chunks[..total_expected] {
        payload.extend_from_slice(c);
    }
    header.payload = payload;
    vpn_inflate_payload(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base36_base32_base64_roundtrip() {
        let orig = [0x00, 0x01, 0x02, 0x10, 0x20, 0x30, 0x40, 0xFE, 0xFF];
        let e36 = encode_lower_base36(&orig);
        assert_eq!(decode_lower_base36(&e36).unwrap(), orig);
        let upper36: Vec<u8> = e36.iter().map(|c| c.to_ascii_uppercase()).collect();
        assert_eq!(decode_lower_base36(&upper36).unwrap(), orig);

        let e32 = encode_lower_base32(&orig);
        assert_eq!(decode_lower_base32(&e32).unwrap(), orig);

        let e64 = encode_raw_base64(&orig);
        assert_eq!(decode_raw_base64(&e64).unwrap(), orig);
    }

    #[test]
    fn test_security_all_methods() {
        let pt = b"masterdnsvpn-roundtrip-test";
        let key = b"0123456789abcdef0123456789abcdef";
        for method in 0..=5 {
            let codec = SecurityCodec::new(method, key).unwrap();
            let ct = codec.encrypt(pt).unwrap();
            let dec = codec.decrypt(&ct).unwrap().unwrap();
            assert_eq!(dec, pt);

            let enc_str = codec.encrypt_and_encode(pt).unwrap();
            let dec2 = codec.decode_and_decrypt(&enc_str).unwrap().unwrap();
            assert_eq!(dec2, pt);
        }
    }

    #[test]
    fn test_compression_all_types() {
        let data = b"abcabcabcabcabcabcabcabc".repeat(16);
        for ct in [COMP_ZSTD, COMP_LZ4, COMP_ZLIB] {
            let (comp, used) = compress_payload(&data, ct, DEFAULT_MIN_COMP_SIZE as isize);
            assert_eq!(used, ct);
            assert!(comp.len() < data.len());
            let decomp = try_decompress_payload(&comp, used).unwrap();
            assert_eq!(decomp, data);
        }
    }

    #[test]
    fn test_vpn_dns_chunked_roundtrip() {
        let query = build_txt_question_packet(b"ANHfwjAU21.aa.CoM", DNS_RECORD_TYPE_TXT, 4096).unwrap();
        let payload = vec![0xABu8; 700];
        for base_enc in [false, true] {
            let resp = build_vpn_response_packet(
                &query,
                b"anhfwjau21.aa.com",
                VpnBuildArgs {
                    session_id: 7,
                    packet_type: PACKET_STREAM_DATA,
                    session_cookie: 9,
                    stream_id: 1,
                    sequence_num: 2,
                    fragment_id: 0,
                    total_fragments: 1,
                    compression_type: COMP_ZSTD,
                    payload: &payload,
                },
                base_enc,
            )
            .unwrap();
            let pkt = extract_vpn_response(&resp, base_enc).unwrap();
            assert_eq!(pkt.session_id, 7);
            assert_eq!(pkt.packet_type, PACKET_STREAM_DATA);
            assert_eq!(pkt.payload, payload);
        }
    }
}
