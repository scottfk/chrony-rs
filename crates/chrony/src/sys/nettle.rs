//! Nettle 3, as `hash_nettle.c` and `cmac_nettle.c` use it: the hash table from
//! `nettle_get_hashes()`, AES-CMAC, and `memeql_sec`.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};

type InitFn = unsafe extern "C" fn(ctx: *mut c_void);
type UpdateFn = unsafe extern "C" fn(ctx: *mut c_void, length: usize, data: *const u8);
type DigestFn = unsafe extern "C" fn(ctx: *mut c_void, length: usize, digest: *mut u8);

/// `struct nettle_hash` (Nettle 3).
#[repr(C)]
struct NettleHash {
    name: *const c_char,
    context_size: c_uint,
    digest_size: c_uint,
    block_size: c_uint,
    init: Option<InitFn>,
    update: Option<UpdateFn>,
    digest: Option<DigestFn>,
}

/// An opaque context buffer, big and aligned enough for any of Nettle's hash and
/// CMAC contexts (the largest, `cmac_aes256_ctx`, is about 300 bytes; `sha3` 350).
#[repr(C, align(16))]
struct Ctx([u8; 1024]);

#[link(name = "nettle")]
unsafe extern "C" {
    fn nettle_get_hashes() -> *const *const NettleHash;
    fn nettle_memeql_sec(a: *const c_void, b: *const c_void, n: usize) -> c_int;
    fn nettle_cmac_aes128_set_key(ctx: *mut c_void, key: *const u8);
    fn nettle_cmac_aes128_update(ctx: *mut c_void, length: usize, data: *const u8);
    fn nettle_cmac_aes128_digest(ctx: *mut c_void, length: usize, digest: *mut u8);
    fn nettle_cmac_aes256_set_key(ctx: *mut c_void, key: *const u8);
    fn nettle_cmac_aes256_update(ctx: *mut c_void, length: usize, data: *const u8);
    fn nettle_cmac_aes256_digest(ctx: *mut c_void, length: usize, digest: *mut u8);
}

/// One of Nettle's hash functions.
#[derive(Debug, Clone, Copy)]
pub struct Hash(*const NettleHash);

impl Hash {
    /// The entry of `nettle_hashes` with this name that has a context size and an init
    /// function, as `HSH_GetHashId()` requires.
    pub fn lookup(name: &[u8]) -> Option<Hash> {
        // SAFETY: nettle_get_hashes returns a NULL-terminated array of valid entries.
        unsafe {
            let mut p = nettle_get_hashes();
            while !(*p).is_null() {
                let h = &**p;
                if CStr::from_ptr(h.name).to_bytes() == name {
                    if h.context_size == 0 || h.init.is_none() {
                        return None;
                    }
                    return Some(Hash(*p));
                }
                p = p.add(1);
            }
        }
        None
    }

    pub fn digest_size(self) -> usize {
        // SAFETY: self points to an entry of Nettle's static table.
        unsafe { (*self.0).digest_size as usize }
    }

    /// init, update with `in1`, update with `in2` if given, digest: the full digest.
    pub fn hash(self, in1: &[u8], in2: Option<&[u8]>) -> Vec<u8> {
        // SAFETY: self points to an entry of Nettle's static table, whose context fits
        // in Ctx (checked) and whose functions take it; the inputs are valid buffers.
        unsafe {
            let h = &*self.0;
            assert!(h.context_size as usize <= std::mem::size_of::<Ctx>());
            let mut ctx = Box::new(Ctx([0; 1024]));
            let c: *mut c_void = (&mut *ctx as *mut Ctx).cast();
            (h.init.expect("checked in lookup"))(c);
            (h.update.expect("nettle hash"))(c, in1.len(), in1.as_ptr());
            if let Some(in2) = in2 {
                (h.update.expect("nettle hash"))(c, in2.len(), in2.as_ptr());
            }
            let mut out = vec![0u8; h.digest_size as usize];
            (h.digest.expect("nettle hash"))(c, out.len(), out.as_mut_ptr());
            out
        }
    }
}

/// An AES-CMAC key (`struct cmac_aes128_ctx` or `cmac_aes256_ctx`).
pub struct Cmac {
    ctx: Box<Ctx>,
    aes256: bool,
}

impl std::fmt::Debug for Cmac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cmac").field("aes256", &self.aes256).finish_non_exhaustive()
    }
}

/// `CMAC128_DIGEST_SIZE`.
pub const CMAC128_DIGEST_SIZE: usize = 16;

impl Cmac {
    /// `cmac_aes{128,256}_set_key()`; `key` is 16 or 32 bytes.
    pub fn new(key: &[u8]) -> Cmac {
        let mut ctx = Box::new(Ctx([0; 1024]));
        let c: *mut c_void = (&mut *ctx as *mut Ctx).cast();
        let aes256 = match key.len() {
            16 => false,
            32 => true,
            _ => panic!("CMAC key length {}", key.len()),
        };
        // SAFETY: ctx is big enough for either context; key has the right length.
        unsafe {
            if aes256 {
                nettle_cmac_aes256_set_key(c, key.as_ptr());
            } else {
                nettle_cmac_aes128_set_key(c, key.as_ptr());
            }
        }
        Cmac { ctx, aes256 }
    }

    /// update + digest: the 16-byte MAC (the digest resets the context for the next
    /// message, as Nettle does).
    pub fn hash(&mut self, data: &[u8]) -> [u8; CMAC128_DIGEST_SIZE] {
        let c: *mut c_void = (&mut *self.ctx as *mut Ctx).cast();
        let mut out = [0u8; CMAC128_DIGEST_SIZE];
        // SAFETY: c is the context set up in new(); the buffers are valid.
        unsafe {
            if self.aes256 {
                nettle_cmac_aes256_update(c, data.len(), data.as_ptr());
                nettle_cmac_aes256_digest(c, out.len(), out.as_mut_ptr());
            } else {
                nettle_cmac_aes128_update(c, data.len(), data.as_ptr());
                nettle_cmac_aes128_digest(c, out.len(), out.as_mut_ptr());
            }
        }
        out
    }
}

/// `nettle_memeql_sec(a, b, n)`.
pub fn memeql_sec(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().min(b.len());
    // SAFETY: both buffers have at least n bytes.
    unsafe { nettle_memeql_sec(a.as_ptr().cast(), b.as_ptr().cast(), n) != 0 }
}
