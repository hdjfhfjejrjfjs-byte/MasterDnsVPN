//! Helpers that reproduce Go standard library semantics byte for byte, so the Rust ports return
//! exactly what the Go code they replace returned.

use std::cell::Cell;

thread_local! {
    /// Offset of the last `CorruptInputError` produced by [`go_base32_decode`] or
    /// [`go_raw_base64_decode`] on this thread; the FFI layer hands it to Go.
    pub static LAST_CORRUPT_OFFSET: Cell<usize> = const { Cell::new(0) };
}

#[inline]
pub fn set_corrupt_offset(off: usize) {
    LAST_CORRUPT_OFFSET.with(|c| c.set(off));
}

#[inline]
pub fn last_corrupt_offset() -> usize {
    LAST_CORRUPT_OFFSET.with(|c| c.get())
}

/// Go `utf8.DecodeRune`: `None` for an invalid or incomplete encoding (Go's `RuneError`, width 1).
fn decode_first_rune(b: &[u8]) -> Option<(char, usize)> {
    for n in 1..=b.len().min(4) {
        if let Ok(s) = std::str::from_utf8(&b[..n]) {
            return s.chars().next().map(|c| (c, n));
        }
    }
    None
}

/// Go `utf8.DecodeLastRune`.
fn decode_last_rune(b: &[u8]) -> Option<(char, usize)> {
    for n in 1..=b.len().min(4) {
        if let Ok(s) = std::str::from_utf8(&b[b.len() - n..]) {
            let mut it = s.chars();
            let c = it.next()?;
            if it.next().is_none() {
                return Some((c, n));
            }
            return None;
        }
    }
    None
}

/// Go `unicode.IsSpace` (identical to the Unicode `White_Space` property Rust uses).
#[inline]
fn go_is_space(c: char) -> bool {
    c.is_whitespace()
}

/// Go `strings.TrimSpace`, including how it stops at invalid UTF-8.
pub fn go_trim_space(s: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < s.len() {
        match decode_first_rune(&s[start..]) {
            Some((c, n)) if go_is_space(c) => start += n,
            _ => break,
        }
    }
    let mut end = s.len();
    while end > start {
        match decode_last_rune(&s[start..end]) {
            Some((c, n)) if go_is_space(c) => end -= n,
            _ => break,
        }
    }
    &s[start..end]
}

/// Go `strings.TrimSuffix(s, ".")`.
#[inline]
pub fn go_trim_dot_suffix(s: &[u8]) -> &[u8] {
    s.strip_suffix(b".").unwrap_or(s)
}

const B32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const B32_LOWER_MAP: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 32 {
        t[B32_LOWER[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// Go `base32.NewEncoding(lower).WithPadding(NoPadding).Decode`: newlines are stripped, a 1-, 3-
/// or 6-character tail is dropped without error, and byte 0xFF (`byte(NoPadding)`) is taken as
/// padding. `Err` carries the `CorruptInputError` offset.
pub fn go_base32_decode(raw: &[u8]) -> Result<Vec<u8>, usize> {
    let buf: Vec<u8> = raw.iter().copied().filter(|&b| b != b'\r' && b != b'\n').collect();
    let olen = buf.len();
    let mut src: &[u8] = &buf;
    let mut out = Vec::with_capacity(olen / 8 * 5 + olen % 8 * 5 / 8);
    let mut end = false;
    while !src.is_empty() && !end {
        let mut dbuf = [0u8; 8];
        let mut dlen = 8usize;
        let mut j = 0usize;
        while j < 8 {
            if src.is_empty() {
                dlen = j;
                end = true;
                break;
            }
            let c = src[0];
            src = &src[1..];
            if c == 0xFF && j >= 2 && src.len() < 8 {
                if src.len() + j < 8 - 1 {
                    return Err(olen);
                }
                for k in 0..(8 - 1 - j) {
                    if src.len() > k && src[k] != 0xFF {
                        return Err(olen - src.len() + k - 1);
                    }
                }
                dlen = j;
                end = true;
                if dlen == 1 || dlen == 3 || dlen == 6 {
                    return Err(olen - src.len() - 1);
                }
                break;
            }
            let v = B32_LOWER_MAP[c as usize];
            if v == 0xFF {
                return Err(olen - src.len() - 1);
            }
            dbuf[j] = v;
            j += 1;
        }
        let mut q = [0u8; 5];
        q[4] = dbuf[6] << 5 | dbuf[7];
        q[3] = dbuf[4] << 7 | dbuf[5] << 2 | dbuf[6] >> 3;
        q[2] = dbuf[3] << 4 | dbuf[4] >> 1;
        q[1] = dbuf[1] << 6 | dbuf[2] << 1 | dbuf[3] >> 4;
        q[0] = dbuf[0] << 3 | dbuf[1] >> 2;
        let n = match dlen {
            8 => 5,
            7 => 4,
            5 => 3,
            4 => 2,
            2 => 1,
            _ => 0,
        };
        out.extend_from_slice(&q[..n]);
    }
    Ok(out)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const B64_STD_MAP: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 64 {
        t[B64_STD[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// Go `base64.RawStdEncoding.Decode`: newlines are skipped, '=' is invalid, trailing bits are not
/// checked. `Err` carries the `CorruptInputError` offset.
pub fn go_raw_base64_decode(src: &[u8]) -> Result<Vec<u8>, usize> {
    let mut out = Vec::with_capacity(src.len() * 6 / 8);
    let mut si = 0usize;
    while si < src.len() {
        let mut dbuf = [0u8; 4];
        let mut dlen = 4usize;
        let mut j = 0usize;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out);
                }
                if j == 1 {
                    return Err(si - j);
                }
                dlen = j;
                break;
            }
            let c = src[si];
            si += 1;
            let v = B64_STD_MAP[c as usize];
            if v != 0xFF {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            return Err(si - 1);
        }
        let val = (dbuf[0] as u32) << 18 | (dbuf[1] as u32) << 12 | (dbuf[2] as u32) << 6 | dbuf[3] as u32;
        let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
        out.extend_from_slice(&bytes[..dlen - 1]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_go_trim_space() {
        assert_eq!(go_trim_space(b"  a.com \t"), b"a.com");
        assert_eq!(go_trim_space("\u{a0}a\u{85}".as_bytes()), b"a");
        assert_eq!(go_trim_space(b"\xff a "), b"\xff a");
        assert_eq!(go_trim_space(b" \xc2"), b"\xc2");
    }

    #[test]
    fn test_go_base32_tails_and_errors() {
        // "my" -> 2 bytes need 4 chars; a 1/3/6 char tail is dropped silently by Go.
        assert_eq!(go_base32_decode(b"nv4q").unwrap(), b"my");
        assert_eq!(go_base32_decode(b"nv4qa").unwrap(), b"my\x00");
        assert_eq!(go_base32_decode(b"nv4qaa").unwrap(), Vec::<u8>::new());
        assert_eq!(go_base32_decode(b"nv4").unwrap(), Vec::<u8>::new());
        assert_eq!(go_base32_decode(b"nv\r\n4q").unwrap(), b"my");
        assert_eq!(go_base32_decode(b"nv4!"), Err(3));
        assert_eq!(go_base32_decode(b"a").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn test_go_raw_base64() {
        assert_eq!(go_raw_base64_decode(b"aGk").unwrap(), b"hi");
        assert_eq!(go_raw_base64_decode(b"aG\nk").unwrap(), b"hi");
        assert_eq!(go_raw_base64_decode(b"aGl"), Ok(b"hi".to_vec())); // trailing bits not checked
        assert_eq!(go_raw_base64_decode(b"aGk="), Err(3));
        assert_eq!(go_raw_base64_decode(b"aGkxa"), Err(4));
    }
}
