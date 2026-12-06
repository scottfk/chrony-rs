//! `ntp_ext.c`: NTPv4 extension fields (RFC 7822).

use crate::ntp::{NTP_HEADER_LENGTH, NTP_MAX_V4_MAC_LENGTH, NTP_MIN_EF_LENGTH, NTP_PACKET_SIZE, NtpPacket, PacketInfo};

/// The header of an extension field: type and length.
const HEADER_SIZE: i32 = 4;

/// `format_field()`: write the header of a field at `start`, returning the
/// field's length and the start of its body.
fn format_field(buffer: &mut [u8], start: i32, type_: i32, body_length: i32) -> Option<(i32, usize)> {
    let buffer_length = buffer.len() as i32;
    if start < 0 || buffer_length <= start || buffer_length - start < HEADER_SIZE || start % 4 != 0 {
        return None;
    }

    if body_length < 0
        || HEADER_SIZE + body_length > 0xffff
        || start + HEADER_SIZE + body_length > buffer_length
        || body_length % 4 != 0
    {
        return None;
    }

    let s = start as usize;
    buffer[s..s + 2].copy_from_slice(&(type_ as u16).to_be_bytes());
    buffer[s + 2..s + 4].copy_from_slice(&((HEADER_SIZE + body_length) as u16).to_be_bytes());
    Some((HEADER_SIZE + body_length, s + HEADER_SIZE as usize))
}

/// `NEF_SetField()`: the length of the field.
pub fn set_field(buffer: &mut [u8], start: i32, type_: i32, body: &[u8]) -> Option<i32> {
    let (length, b) = format_field(buffer, start, type_, body.len() as i32)?;
    buffer[b..b + body.len()].copy_from_slice(body);
    Some(length)
}

/// `NEF_AddBlankField()`: the offset of the new field's body in the packet.
pub fn add_blank_field(packet: &mut NtpPacket, info: &mut PacketInfo, type_: i32, body_length: i32) -> Option<usize> {
    let length = info.length;

    if length < NTP_HEADER_LENGTH as i32 || length >= NTP_PACKET_SIZE as i32 || length % 4 != 0 {
        return None;
    }

    // Only NTPv4 packets can have extension fields
    if info.version != 4 {
        return None;
    }

    let (ef_length, body) = format_field(&mut packet.0, length, type_, body_length)?;

    if ef_length < NTP_MIN_EF_LENGTH as i32 {
        return None;
    }

    info.length += ef_length;
    info.ext_fields += 1;

    Some(body)
}

/// `NEF_AddField()`.
pub fn add_field(packet: &mut NtpPacket, info: &mut PacketInfo, type_: i32, body: &[u8]) -> bool {
    let Some(b) = add_blank_field(packet, info, type_, body.len() as i32) else {
        return false;
    };
    packet.0[b..b + body.len()].copy_from_slice(body);
    true
}

/// A parsed extension field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub length: i32,
    pub type_: i32,
    /// The offset of the body in the buffer.
    pub body: usize,
    pub body_length: i32,
}

/// `NEF_ParseSingleField()`: the field at `start` of the first `buffer_length`
/// bytes of `buffer`.
pub fn parse_single_field(buffer: &[u8], buffer_length: i32, start: i32) -> Option<Field> {
    if buffer_length < 0 || start < 0 || buffer_length <= start || buffer_length - start < HEADER_SIZE {
        return None;
    }

    let s = start as usize;
    let ef_length = u16::from_be_bytes([buffer[s + 2], buffer[s + 3]]) as i32;

    if ef_length < HEADER_SIZE || start + ef_length > buffer_length || ef_length % 4 != 0 {
        return None;
    }

    Some(Field {
        length: ef_length,
        type_: u16::from_be_bytes([buffer[s], buffer[s + 1]]) as i32,
        body: s + HEADER_SIZE as usize,
        body_length: ef_length - HEADER_SIZE,
    })
}

/// `NEF_ParseField()`: the field at `start` of an NTPv4 packet of `packet_length`
/// bytes, if it's not a MAC.
pub fn parse_field(packet: &NtpPacket, packet_length: i32, start: i32) -> Option<Field> {
    if packet_length <= NTP_HEADER_LENGTH as i32
        || packet_length > NTP_PACKET_SIZE as i32
        || packet_length <= start
        || packet_length % 4 != 0
        || start < NTP_HEADER_LENGTH as i32
        || start % 4 != 0
    {
        return None;
    }

    // Only NTPv4 packets have extension fields
    if crate::ntp::lvm_to_version(packet.lvm()) != 4 {
        return None;
    }

    // Check if the remaining data is a MAC. RFC 7822 specifies the maximum
    // length of a MAC in NTPv4 packets in order to enable deterministic parsing.
    if packet_length - start <= NTP_MAX_V4_MAC_LENGTH as i32 {
        return None;
    }

    let f = parse_single_field(&packet.0, packet_length, start)?;

    if f.length < NTP_MIN_EF_LENGTH as i32 {
        return None;
    }

    Some(f)
}
