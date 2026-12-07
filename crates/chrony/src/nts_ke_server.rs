//! `nts_ke_server.c`: the NTS-KE server, ported with NTS in a later phase. Without
//! NTS server certificates (which `nts_ntp_server::initialise()` refuses for now)
//! there is no server: no helpers, sockets or keys to save.

use crate::{conf, log_fatal, msg, sys};

/// `DUMP_FILENAME`.
const DUMP_FILENAME: &[u8] = b"ntskeys";

/// `NKS_PreInitialise()`.
pub fn pre_initialise() {}

/// `NKS_Initialise()`.
pub fn initialise() {}

/// `NKS_Finalise()`.
pub fn finalise() {}

/// `NKS_DumpKeys()`: key rotation is disabled without a server.
pub fn dump_keys() {}

/// `NKS_ReloadKeys()`: loads the keys of a dump file into the (unused) server
/// keys.
pub fn reload_keys() {
    let Some(dir) = conf::with(|c| c.nts_dump_dir.clone()) else {
        return;
    };
    if sys::access(&msg!(&dir[..], "/", DUMP_FILENAME), libc::F_OK).is_ok() {
        log_fatal!("NTS server keys not supported yet");
    }
}
