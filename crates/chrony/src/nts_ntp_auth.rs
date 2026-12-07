//! `nts_ntp_auth.c`: the NTS Authenticator and Encrypted Extension Fields field of
//! NTP packets (RFC 8915, section 5.6): a nonce and a SIV ciphertext of the
//! encrypted fields, authenticating the packet before the field.

use crate::ntp::{NTP_EF_NTS_AUTH_AND_EEF, NtpPacket, PacketInfo};
use crate::siv::Siv;
use crate::{debug_log, ntp_ext};

// The constants of `nts_ntp.h`.

/// `NTP_KOD_NTS_NAK`.
pub const NTP_KOD_NTS_NAK: u32 = 0x4e54534e;
/// `NTS_MIN_UNIQ_ID_LENGTH`.
pub const NTS_MIN_UNIQ_ID_LENGTH: usize = 32;
/// `NTS_MIN_UNPADDED_NONCE_LENGTH`.
pub const NTS_MIN_UNPADDED_NONCE_LENGTH: i32 = 16;
/// `NTS_MAX_COOKIES`.
pub const NTS_MAX_COOKIES: usize = 8;

/// `sizeof (struct AuthHeader)`: the nonce and ciphertext lengths.
const HEADER_SIZE: i32 = 4;

/// `get_padding_length()`.
fn get_padding_length(length: i32) -> i32 {
    if !(length as u32).is_multiple_of(4) { 4 - (length as u32 % 4) as i32 } else { 0 }
}

/// `get_padded_length()`.
fn get_padded_length(length: i32) -> i32 {
    length + get_padding_length(length)
}

/// `NNA_GenerateAuthEF()`: adds the field with the first bytes of `nonce` (as many
/// as the cipher takes) and the encrypted `plaintext`, padded to at least
/// `min_ef_length` bytes.
pub fn generate_auth_ef(
    packet: &mut NtpPacket,
    info: &mut PacketInfo,
    siv: &Siv,
    nonce: &[u8],
    plaintext: &[u8],
    min_ef_length: i32,
) -> bool {
    let max_nonce_length = nonce.len() as i32;

    if max_nonce_length <= 0 {
        debug_log!("Invalid nonce/plaintext length");
        return false;
    }

    let assoc_length = info.length;
    let max_siv_nonce_length = siv.get_max_nonce_length();
    let nonce_length = max_nonce_length.min(max_siv_nonce_length);
    let ciphertext_length = siv.get_tag_length() + plaintext.len() as i32;
    let nonce_padding = get_padding_length(nonce_length);
    let ciphertext_padding = get_padding_length(ciphertext_length);
    let min_ef_length = get_padded_length(min_ef_length);

    let mut auth_length = HEADER_SIZE + nonce_length + nonce_padding + ciphertext_length + ciphertext_padding;
    let mut additional_padding = (min_ef_length - auth_length - 4).max(0);
    additional_padding = (NTS_MIN_UNPADDED_NONCE_LENGTH.min(max_siv_nonce_length) - nonce_length - nonce_padding)
        .max(additional_padding);
    auth_length += additional_padding;

    let Some(header) = ntp_ext::add_blank_field(packet, info, NTP_EF_NTS_AUTH_AND_EEF as i32, auth_length) else {
        debug_log!("Could not add EF");
        return false;
    };

    let p = &mut packet.0;
    p[header..header + 2].copy_from_slice(&(nonce_length as u16).to_be_bytes());
    p[header + 2..header + 4].copy_from_slice(&(ciphertext_length as u16).to_be_bytes());

    let body = header + HEADER_SIZE as usize;
    let ciphertext = body + (nonce_length + nonce_padding) as usize;
    let (cl, cp, ap) = (ciphertext_length as usize, ciphertext_padding as usize, additional_padding as usize);

    assert_eq!(header + auth_length as usize, ciphertext + cl + cp + ap);

    let nl = nonce_length as usize;
    p[body..body + nl].copy_from_slice(&nonce[..nl]);
    p[body + nl..body + nl + nonce_padding as usize].fill(0);

    let assoc = p[..assoc_length as usize].to_vec();
    if !siv.encrypt(&nonce[..nl], &assoc, plaintext, &mut p[ciphertext..ciphertext + cl]) {
        debug_log!("SIV encrypt failed");
        info.length = assoc_length;
        info.ext_fields -= 1;
        return false;
    }

    p[ciphertext + cl..ciphertext + cl + cp + ap].fill(0);

    true
}

/// `NNA_DecryptAuthEF()`: the length of the plaintext decrypted into `plaintext`
/// from the field at `ef_start`, if it's an authentic Authenticator field.
pub fn decrypt_auth_ef(
    packet: &NtpPacket,
    info: &PacketInfo,
    siv: &Siv,
    ef_start: i32,
    plaintext: &mut [u8],
) -> Option<usize> {
    let buffer_length = plaintext.len() as i32;

    let field = ntp_ext::parse_field(packet, info.length, ef_start)?;

    if field.type_ != NTP_EF_NTS_AUTH_AND_EEF as i32 || field.body_length < HEADER_SIZE {
        return None;
    }

    let p = &packet.0;
    let header = field.body;
    let nonce_length = u16::from_be_bytes([p[header], p[header + 1]]) as i32;
    let ciphertext_length = u16::from_be_bytes([p[header + 2], p[header + 3]]) as i32;

    if get_padded_length(nonce_length) + get_padded_length(ciphertext_length) > field.body_length {
        return None;
    }

    let nonce = header + HEADER_SIZE as usize;
    let ciphertext = nonce + get_padded_length(nonce_length) as usize;

    let max_siv_nonce_length = siv.get_max_nonce_length();
    let siv_tag_length = siv.get_tag_length();

    if nonce_length < 1 || ciphertext_length < siv_tag_length || ciphertext_length - siv_tag_length > buffer_length {
        debug_log!("Unexpected nonce/ciphertext length");
        return None;
    }

    if HEADER_SIZE + NTS_MIN_UNPADDED_NONCE_LENGTH.min(max_siv_nonce_length) + get_padded_length(ciphertext_length)
        > field.body_length
    {
        debug_log!("Missing padding");
        return None;
    }

    let plaintext_length = (ciphertext_length - siv_tag_length) as usize;

    if !siv.decrypt(
        &p[nonce..nonce + nonce_length as usize],
        &p[..ef_start as usize],
        &p[ciphertext..ciphertext + ciphertext_length as usize],
        &mut plaintext[..plaintext_length],
    ) {
        debug_log!("SIV decrypt failed");
        return None;
    }

    Some(plaintext_length)
}
