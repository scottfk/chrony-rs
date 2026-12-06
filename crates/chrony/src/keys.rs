//! `keys.c`: the symmetric keys from the `keyfile`, and MACs made with them.

use crate::cmac;
use crate::cmdparse;
use crate::conf;
use crate::hash;
use crate::log;
use crate::sys;
use crate::util;
use std::cell::RefCell;

/// Consider 80 bits as the absolute minimum for a secure key
const MIN_SECURE_KEY_LENGTH: usize = 10;

#[derive(Debug)]
enum KeyData {
    /// `NTP_MAC`: the key and the hash.
    NtpMac { value: Vec<u8>, hash_id: i32 },
    /// `CMAC`.
    Cmac(cmac::Instance),
}

#[derive(Debug)]
struct Key {
    id: u32,
    type_: i32,
    length: usize,
    data: KeyData,
}

#[derive(Debug)]
struct State {
    keys: Vec<Key>,
    cache: Option<(u32, usize)>,
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State { keys: Vec::new(), cache: None }) };
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `KEY_Initialise()`.
pub fn initialise() {
    with(|s| s.cache = None);
    reload();
}

/// `KEY_Finalise()`.
pub fn finalise() {
    with(|s| {
        s.keys.clear();
        s.cache = None;
    });
}

/// `decode_key()`: the key's bytes, or `None` (C's length 0).
fn decode_key(key: &[u8]) -> Option<Vec<u8>> {
    let len = key.len();
    if let Some(k) = key.strip_prefix(b"ASCII:") {
        (!k.is_empty()).then(|| k.to_vec())
    } else if let Some(k) = key.strip_prefix(b"HEX:") {
        util::hex_to_bytes(k, len)
    } else {
        // assume ASCII
        (len > 0).then(|| key.to_vec())
    }
}

/// `KEY_Reload()`.
pub fn reload() {
    with(|s| {
        s.keys.clear();
        s.cache = None;
    });

    let Some(key_file) = conf::get_keys_file() else { return };
    let mut line_number: u32 = 0;

    util::check_file_permissions(&key_file, 0o771);

    let Some(f) = util::open_file(None, &key_file, None, b'r', 0) else {
        log!(Warn, "Could not open keyfile ", &key_file);
        return;
    };

    let mut keys: Vec<Key> = Vec::new();
    while let Some(raw) = f.gets(2048) {
        line_number += 1;

        let line = cmdparse::normalize_line(&raw);
        if line.is_empty() {
            continue;
        }

        let Some((id, key_type, key_value)) = cmdparse::parse_key(&line) else {
            log!(Warn, "Could not parse key at line ", line_number, " in file ", &key_file);
            continue;
        };

        let Some(value) = decode_key(&key_value) else {
            log!(Warn, "Could not decode key ", id);
            continue;
        };

        let hash_algorithm = util::hash_name_to_algorithm(&key_type);
        let cmac_algorithm = util::cmac_name_to_algorithm(&key_type);

        if hash_algorithm != 0 {
            let hash_id = hash::get_hash_id(hash_algorithm);
            if hash_id < 0 {
                log!(Warn, "Unsupported hash function in key ", id);
                continue;
            }
            keys.push(Key { id, type_: hash_algorithm, length: value.len(), data: KeyData::NtpMac { value, hash_id } });
        } else if cmac_algorithm != 0 {
            let cmac_key_length = cmac::get_key_length(cmac_algorithm);
            if cmac_key_length == 0 {
                log!(Warn, "Unsupported cipher in key ", id);
                continue;
            } else if cmac_key_length != value.len() {
                log!(Warn, "Invalid length of ", &key_type, " key ", id, " (expected ", 8 * cmac_key_length, " bits)");
                continue;
            }
            let inst = cmac::create_instance(cmac_algorithm, &value).expect("length checked");
            keys.push(Key { id, type_: cmac_algorithm, length: value.len(), data: KeyData::Cmac(inst) });
        } else {
            log!(Warn, "Invalid type in key ", id);
            continue;
        }
    }

    f.close();

    // Sort keys into order.  Note, if there's a duplicate, it is arbitrary which one
    // we use later - the user should have been more careful!  (glibc's qsort decides.)
    let order = sys::qsort_by_u32(&keys.iter().enumerate().map(|(i, k)| (k.id, i)).collect::<Vec<_>>());
    let mut slots: Vec<Option<Key>> = keys.into_iter().map(Some).collect();
    let keys: Vec<Key> = order.into_iter().map(|i| slots[i].take().expect("a permutation")).collect();

    log!(Info, "Loaded ", keys.len(), " symmetric keys");

    // Check for duplicates
    for i in 1..keys.len() {
        if keys[i - 1].id == keys[i].id {
            log!(Warn, "Detected duplicate key ", keys[i - 1].id);
        }
    }

    with(|s| s.keys = keys);
}

/// `lookup_key()`: glibc's `bsearch()`, which decides which of duplicate ids is found.
fn lookup_key(keys: &[Key], id: u32) -> Option<usize> {
    let (mut l, mut u) = (0usize, keys.len());
    while l < u {
        let idx = (l + u) / 2;
        let k = keys[idx].id;
        if id < k {
            u = idx;
        } else if id > k {
            l = idx + 1;
        } else {
            return Some(idx);
        }
    }
    None
}

/// `get_key_by_id()`: the key's index.
fn get_key_by_id(s: &mut State, key_id: u32) -> Option<usize> {
    if let Some((id, pos)) = s.cache
        && id == key_id
    {
        return Some(pos);
    }
    let pos = lookup_key(&s.keys, key_id)?;
    s.cache = Some((key_id, pos));
    Some(pos)
}

/// `KEY_KeyKnown()`.
pub fn key_known(key_id: u32) -> bool {
    with(|s| get_key_by_id(s, key_id).is_some())
}

/// `generate_auth()` into `out`: the length written.
fn generate_auth(key: &mut Key, data: &[u8], out: &mut [u8]) -> i32 {
    match &mut key.data {
        KeyData::NtpMac { value, hash_id } => hash::hash(*hash_id, value, Some(data), out),
        KeyData::Cmac(inst) => cmac::hash(inst, data, out),
    }
}

/// `KEY_GetAuthLength()`.
pub fn get_auth_length(key_id: u32) -> i32 {
    with(|s| {
        let Some(i) = get_key_by_id(s, key_id) else { return 0 };
        let mut buf = [0u8; hash::MAX_HASH_LENGTH];
        match &mut s.keys[i].data {
            // C hashes empty input: HSH_Hash(id, buf, 0, buf, 0, ...).
            KeyData::NtpMac { hash_id, .. } => hash::hash(*hash_id, &[], Some(&[]), &mut buf),
            KeyData::Cmac(inst) => cmac::hash(inst, &[], &mut buf),
        }
    })
}

/// `KEY_CheckKeyLength()`.
pub fn check_key_length(key_id: u32) -> bool {
    with(|s| get_key_by_id(s, key_id).is_some_and(|i| s.keys[i].length >= MIN_SECURE_KEY_LENGTH))
}

/// `KEY_GetKeyInfo()`: the type and the bits.
pub fn get_key_info(key_id: u32) -> Option<(i32, i32)> {
    with(|s| get_key_by_id(s, key_id).map(|i| (s.keys[i].type_, 8 * s.keys[i].length as i32)))
}

/// `KEY_GenerateAuth()`: `out.len()` is C's `auth_len`; returns the length written.
pub fn generate_auth_by_id(key_id: u32, data: &[u8], out: &mut [u8]) -> i32 {
    with(|s| {
        let Some(i) = get_key_by_id(s, key_id) else { return 0 };
        generate_auth(&mut s.keys[i], data, out)
    })
}

/// `KEY_CheckAuth()`.
pub fn check_auth(key_id: u32, data: &[u8], auth: &[u8], trunc_len: i32) -> bool {
    with(|s| {
        let Some(i) = get_key_by_id(s, key_id) else { return false };
        let mut buf = [0u8; hash::MAX_HASH_LENGTH];
        let hash_len = generate_auth(&mut s.keys[i], data, &mut buf);
        hash_len.min(trunc_len) == auth.len() as i32 && util::is_memory_equal(&buf, auth, auth.len())
    })
}
