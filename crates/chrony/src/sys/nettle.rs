//! Nettle 3, as `hash_nettle.c`, `cmac_nettle.c` and `siv_nettle.c` use it: the
//! hash table from `nettle_get_hashes()`, AES-CMAC, AES-SIV-CMAC and AES-GCM-SIV,
//! and `memeql_sec`.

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
    fn nettle_siv_cmac_aes128_set_key(ctx: *mut c_void, key: *const u8);
    fn nettle_siv_cmac_aes128_encrypt_message(
        ctx: *const c_void,
        nlength: usize,
        nonce: *const u8,
        alength: usize,
        adata: *const u8,
        clength: usize,
        dst: *mut u8,
        src: *const u8,
    );
    fn nettle_siv_cmac_aes128_decrypt_message(
        ctx: *const c_void,
        nlength: usize,
        nonce: *const u8,
        alength: usize,
        adata: *const u8,
        mlength: usize,
        dst: *mut u8,
        src: *const u8,
    ) -> c_int;
    fn nettle_aes128_set_encrypt_key(ctx: *mut c_void, key: *const u8);
    fn nettle_siv_gcm_aes128_encrypt_message(
        ctx: *const c_void,
        nlength: usize,
        nonce: *const u8,
        alength: usize,
        adata: *const u8,
        clength: usize,
        dst: *mut u8,
        src: *const u8,
    );
    fn nettle_siv_gcm_aes128_decrypt_message(
        ctx: *const c_void,
        nlength: usize,
        nonce: *const u8,
        alength: usize,
        adata: *const u8,
        mlength: usize,
        dst: *mut u8,
        src: *const u8,
    ) -> c_int;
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

/// The two SIV modes of `siv_nettle.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SivMode {
    /// AES-SIV-CMAC-256 (`struct siv_cmac_aes128_ctx`, a 32-byte key).
    Cmac,
    /// AES-128-GCM-SIV (`struct aes128_ctx`, a 16-byte key).
    Gcm,
}

/// A keyed SIV context.
pub struct SivCtx {
    ctx: Box<Ctx>,
    mode: SivMode,
}

impl std::fmt::Debug for SivCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SivCtx").field("mode", &self.mode).finish_non_exhaustive()
    }
}

impl SivCtx {
    /// `siv_cmac_aes128_set_key()` or `aes128_set_encrypt_key()`; the key has the
    /// mode's length (checked by the caller).
    pub fn new(mode: SivMode, key: &[u8]) -> SivCtx {
        let want = if mode == SivMode::Cmac { 32 } else { 16 };
        assert_eq!(key.len(), want, "SIV key length");
        let mut ctx = Box::new(Ctx([0; 1024]));
        let c: *mut c_void = (&mut *ctx as *mut Ctx).cast();
        // SAFETY: ctx is bigger than either context (384 and 176 bytes) and aligned;
        // the key has the length the function reads.
        unsafe {
            match mode {
                SivMode::Cmac => nettle_siv_cmac_aes128_set_key(c, key.as_ptr()),
                SivMode::Gcm => nettle_aes128_set_encrypt_key(c, key.as_ptr()),
            }
        }
        SivCtx { ctx, mode }
    }

    /// `siv_*_encrypt_message()`: `ciphertext` is the plaintext's length plus the tag.
    pub fn encrypt(&self, nonce: &[u8], assoc: &[u8], plaintext: &[u8], ciphertext: &mut [u8]) {
        assert_eq!(ciphertext.len(), plaintext.len() + 16);
        let c: *const c_void = (&*self.ctx as *const Ctx).cast();
        let args = (nonce.len(), nonce.as_ptr(), assoc.len(), assoc.as_ptr(), ciphertext.len());
        // SAFETY: the context was set up in new(); the lengths are the buffers'.
        unsafe {
            match self.mode {
                SivMode::Cmac => nettle_siv_cmac_aes128_encrypt_message(
                    c,
                    args.0,
                    args.1,
                    args.2,
                    args.3,
                    args.4,
                    ciphertext.as_mut_ptr(),
                    plaintext.as_ptr(),
                ),
                SivMode::Gcm => nettle_siv_gcm_aes128_encrypt_message(
                    c,
                    args.0,
                    args.1,
                    args.2,
                    args.3,
                    args.4,
                    ciphertext.as_mut_ptr(),
                    plaintext.as_ptr(),
                ),
            }
        }
    }

    /// `siv_*_decrypt_message()`: whether the tag was right; `plaintext` is the
    /// ciphertext's length less the tag.
    pub fn decrypt(&self, nonce: &[u8], assoc: &[u8], ciphertext: &[u8], plaintext: &mut [u8]) -> bool {
        assert_eq!(ciphertext.len(), plaintext.len() + 16);
        let c: *const c_void = (&*self.ctx as *const Ctx).cast();
        let args = (nonce.len(), nonce.as_ptr(), assoc.len(), assoc.as_ptr(), plaintext.len());
        // SAFETY: as in encrypt().
        unsafe {
            match self.mode {
                SivMode::Cmac => {
                    nettle_siv_cmac_aes128_decrypt_message(
                        c,
                        args.0,
                        args.1,
                        args.2,
                        args.3,
                        args.4,
                        plaintext.as_mut_ptr(),
                        ciphertext.as_ptr(),
                    ) != 0
                }
                SivMode::Gcm => {
                    nettle_siv_gcm_aes128_decrypt_message(
                        c,
                        args.0,
                        args.1,
                        args.2,
                        args.3,
                        args.4,
                        plaintext.as_mut_ptr(),
                        ciphertext.as_ptr(),
                    ) != 0
                }
            }
        }
    }
}
