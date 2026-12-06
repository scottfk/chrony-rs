//! `cmac.h` with `cmac_nettle.c`: AES-CMAC for symmetric keys, from Nettle.

use crate::sys::nettle::{CMAC128_DIGEST_SIZE, Cmac};

pub const CMC_INVALID: i32 = 0;
pub const CMC_AES128: i32 = 13;
pub const CMC_AES256: i32 = 14;

/// `CMC_GetKeyLength()`.
pub fn get_key_length(algorithm: i32) -> usize {
    match algorithm {
        CMC_AES128 => 16,
        CMC_AES256 => 32,
        _ => 0,
    }
}

/// `CMC_Instance`.
#[derive(Debug)]
pub struct Instance(Cmac);

/// `CMC_CreateInstance()`.
pub fn create_instance(algorithm: i32, key: &[u8]) -> Option<Instance> {
    if key.is_empty() || key.len() != get_key_length(algorithm) {
        return None;
    }
    Some(Instance(Cmac::new(key)))
}

/// `CMC_Hash()`: at most `out.len()` bytes of the MAC written to `out`; the number
/// written.
pub fn hash(inst: &mut Instance, data: &[u8], out: &mut [u8]) -> i32 {
    let out_len = out.len().min(CMAC128_DIGEST_SIZE);
    let d = inst.0.hash(data);
    out[..out_len].copy_from_slice(&d[..out_len]);
    out_len as i32
}
