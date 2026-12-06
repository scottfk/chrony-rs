//! `hash.h` with `hash_nettle.c`: the hash functions for NTP MACs and the reference
//! id of IPv6 sources, from Nettle.

use crate::sys::nettle::Hash;
use std::cell::RefCell;

pub const HSH_INVALID: i32 = 0;
pub const HSH_MD5: i32 = 1;
pub const HSH_SHA1: i32 = 2;
pub const HSH_SHA256: i32 = 3;
pub const HSH_SHA384: i32 = 4;
pub const HSH_SHA512: i32 = 5;
pub const HSH_SHA3_224: i32 = 6;
pub const HSH_SHA3_256: i32 = 7;
pub const HSH_SHA3_384: i32 = 8;
pub const HSH_SHA3_512: i32 = 9;
pub const HSH_TIGER: i32 = 10;
pub const HSH_WHIRLPOOL: i32 = 11;
/// For NTPv4 reference ID
pub const HSH_MD5_NONCRYPTO: i32 = 10000;

/// `MAX_HASH_LENGTH`.
pub const MAX_HASH_LENGTH: usize = 64;

/// The `hashes[]` table: algorithm and Nettle's name.
const HASHES: &[(i32, &[u8])] = &[
    (HSH_MD5, b"md5"),
    (HSH_SHA1, b"sha1"),
    (HSH_SHA256, b"sha256"),
    (HSH_SHA384, b"sha384"),
    (HSH_SHA512, b"sha512"),
    (HSH_SHA3_224, b"sha3_224"),
    (HSH_SHA3_256, b"sha3_256"),
    (HSH_SHA3_384, b"sha3_384"),
    (HSH_SHA3_512, b"sha3_512"),
];

thread_local! {
    /// The Nettle hash found for each entry of `HASHES` (C's `context`, set once).
    static FOUND: RefCell<[Option<Hash>; 9]> = const { RefCell::new([None; 9]) };
}

/// `HSH_GetHashId()`: an index into the table, or -1.
pub fn get_hash_id(algorithm: i32) -> i32 {
    let algorithm = if algorithm == HSH_MD5_NONCRYPTO { HSH_MD5 } else { algorithm };
    let Some(id) = HASHES.iter().position(|&(a, _)| a == algorithm) else { return -1 };
    if FOUND.with(|f| f.borrow()[id].is_some()) {
        return id as i32;
    }
    match Hash::lookup(HASHES[id].1) {
        Some(h) => {
            FOUND.with(|f| f.borrow_mut()[id] = Some(h));
            id as i32
        }
        None => -1,
    }
}

/// `HSH_Hash()`: the hash of `in1` followed by `in2` (if given), at most `out.len()`
/// bytes of it written to `out`; returns the number of bytes written (0 for bad
/// lengths, as C's negative ones).
pub fn hash(id: i32, in1: &[u8], in2: Option<&[u8]>, out: &mut [u8]) -> i32 {
    let h = FOUND.with(|f| f.borrow()[id as usize]).expect("HSH_Hash of an id from HSH_GetHashId");
    if h.digest_size() > MAX_HASH_LENGTH {
        return 0;
    }
    let out_len = out.len().min(h.digest_size());
    let d = h.hash(in1, in2);
    out[..out_len].copy_from_slice(&d[..out_len]);
    out_len as i32
}
