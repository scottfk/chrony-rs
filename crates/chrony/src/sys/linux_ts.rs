//! Linux interface and PHC ioctls of `ntp_io_linux.c` and `sys_linux.c`: interface
//! indexes, ethtool queries, the HW timestamping configuration and PTP clock
//! readings. The structures are the kernel's (sizes checked in the tests).

use crate::util::Timespec;
use libc::{c_int, c_ulong};

pub const SOF_TIMESTAMPING_TX_HARDWARE: c_int = 1 << 0;
pub const SOF_TIMESTAMPING_TX_SOFTWARE: c_int = 1 << 1;
pub const SOF_TIMESTAMPING_RX_HARDWARE: c_int = 1 << 2;
pub const SOF_TIMESTAMPING_RX_SOFTWARE: c_int = 1 << 3;
pub const SOF_TIMESTAMPING_SOFTWARE: c_int = 1 << 4;
pub const SOF_TIMESTAMPING_RAW_HARDWARE: c_int = 1 << 6;
pub const SOF_TIMESTAMPING_OPT_ID: c_int = 1 << 7;
pub const SOF_TIMESTAMPING_OPT_CMSG: c_int = 1 << 10;
pub const SOF_TIMESTAMPING_OPT_PKTINFO: c_int = 1 << 13;
pub const SOF_TIMESTAMPING_OPT_TX_SWHW: c_int = 1 << 14;

pub const SO_SELECT_ERR_QUEUE: c_int = 45;

pub const HWTSTAMP_TX_ON: c_int = 1;
pub const HWTSTAMP_FILTER_NONE: c_int = 0;
pub const HWTSTAMP_FILTER_ALL: c_int = 1;
pub const HWTSTAMP_FILTER_PTP_V2_L4_EVENT: c_int = 6;
pub const HWTSTAMP_FILTER_PTP_V2_EVENT: c_int = 12;
pub const HWTSTAMP_FILTER_NTP_ALL: c_int = 15;

/// `IF_NAMESIZE`.
pub const IF_NAMESIZE: usize = 16;

const SIOCGIFINDEX: c_ulong = 0x8933;
pub const SIOCETHTOOL: c_ulong = 0x8946;
const SIOCSHWTSTAMP: c_ulong = 0x89b0;
const SIOCGHWTSTAMP: c_ulong = 0x89b1;

const ETHTOOL_GSET: u32 = 0x1;
const ETHTOOL_GET_TS_INFO: u32 = 0x41;

const PTP_CLOCK_GETCAPS: c_ulong = 0x80503d01;
pub const PTP_SYS_OFFSET: c_ulong = 0x43403d05;
pub const PTP_SYS_OFFSET_PRECISE: c_ulong = 0xc0403d08;
pub const PTP_SYS_OFFSET_EXTENDED: c_ulong = 0xc4c03d09;
pub const PTP_EXTTS_REQUEST: c_ulong = 0x40103d02;
pub const PTP_PIN_SETFUNC: c_ulong = 0x40603d07;
const PTP_MASK_CLEAR_ALL: c_ulong = 0x3d13;
const PTP_MASK_EN_SINGLE: c_ulong = 0x40043d14;

pub const PTP_ENABLE_FEATURE: u32 = 1 << 0;
pub const PTP_RISING_EDGE: u32 = 1 << 1;
pub const PTP_FALLING_EDGE: u32 = 1 << 2;

pub const PTP_PF_NONE: u32 = 0;
pub const PTP_PF_EXTTS: u32 = 1;

/// `PTP_MAX_SAMPLES`.
pub const PTP_MAX_SAMPLES: usize = 25;

/// `struct ifreq`, with the union as a pointer or an int.
#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    name: [u8; IF_NAMESIZE],
    data: IfReqData,
}

#[repr(C)]
#[derive(Clone, Copy)]
union IfReqData {
    ifindex: c_int,
    data: *mut libc::c_void,
    pad: [u8; 24],
}

/// A zeroed `ifreq` with the name (`snprintf("%s")` into `ifr_name`), or `None` if
/// the name doesn't fit.
fn ifreq(name: &[u8]) -> Option<IfReq> {
    let mut req = IfReq { name: [0; IF_NAMESIZE], data: IfReqData { pad: [0; 24] } };
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    if len >= IF_NAMESIZE {
        return None;
    }
    req.name[..len].copy_from_slice(&name[..len]);
    Some(req)
}

/// The interface name of an `ifreq` as the kernel left it.
fn ifreq_name(req: &IfReq) -> Vec<u8> {
    req.name.iter().take_while(|&&c| c != 0).copied().collect()
}

fn ioctl(fd: c_int, request: c_ulong, arg: *mut libc::c_void) -> Result<(), c_int> {
    // SAFETY: the callers pass pointers to structures of the request's size.
    if unsafe { libc::ioctl(fd, request, arg) } != 0 { Err(crate::sys::errno()) } else { Ok(()) }
}

/// The error of an interface ioctl: `None` if the name didn't fit (no ioctl made),
/// else the errno.
pub type IfError = Option<c_int>;

/// `ioctl(SIOCGIFINDEX)`: the interface's index.
pub fn if_index(fd: c_int, name: &[u8]) -> Result<c_int, IfError> {
    let mut req = ifreq(name).ok_or(None)?;
    ioctl(fd, SIOCGIFINDEX, (&mut req as *mut IfReq).cast()).map_err(Some)?;
    // SAFETY: the kernel set the index member.
    Ok(unsafe { req.data.ifindex })
}

/// `struct ethtool_ts_info`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EthtoolTsInfo {
    pub cmd: u32,
    pub so_timestamping: u32,
    pub phc_index: i32,
    pub tx_types: u32,
    tx_reserved: [u32; 3],
    pub rx_filters: u32,
    rx_reserved: [u32; 3],
}

/// `ioctl(SIOCETHTOOL)` of `ETHTOOL_GET_TS_INFO`, with the name as the kernel
/// left it in the request.
pub fn ethtool_ts_info(fd: c_int, name: &[u8]) -> Result<(EthtoolTsInfo, Vec<u8>), IfError> {
    let mut req = ifreq(name).ok_or(None)?;
    let mut info = EthtoolTsInfo { cmd: ETHTOOL_GET_TS_INFO, ..Default::default() };
    req.data.data = (&mut info as *mut EthtoolTsInfo).cast();
    ioctl(fd, SIOCETHTOOL, (&mut req as *mut IfReq).cast()).map_err(Some)?;
    Ok((info, ifreq_name(&req)))
}

/// `ioctl(SIOCETHTOOL)` of `ETHTOOL_GSET`: `ethtool_cmd_speed()`.
pub fn ethtool_speed(fd: c_int, name: &[u8]) -> Result<u32, IfError> {
    let mut req = ifreq(name).ok_or(None)?;
    // struct ethtool_cmd: 44 bytes, cmd at 0, speed at 12 and speed_hi at 28
    let mut cmd = [0u8; 44];
    cmd[..4].copy_from_slice(&ETHTOOL_GSET.to_ne_bytes());
    req.data.data = cmd.as_mut_ptr().cast();
    ioctl(fd, SIOCETHTOOL, (&mut req as *mut IfReq).cast()).map_err(Some)?;
    let speed = u16::from_ne_bytes([cmd[12], cmd[13]]);
    let speed_hi = u16::from_ne_bytes([cmd[28], cmd[29]]);
    Ok(((speed_hi as u32) << 16) | speed as u32)
}

/// `struct hwtstamp_config`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HwTstampConfig {
    pub flags: c_int,
    pub tx_type: c_int,
    pub rx_filter: c_int,
}

/// `ioctl(SIOCSHWTSTAMP)`, which the kernel may update.
pub fn set_hwtstamp(fd: c_int, name: &[u8], config: &mut HwTstampConfig) -> Result<(), IfError> {
    let mut req = ifreq(name).ok_or(None)?;
    req.data.data = (config as *mut HwTstampConfig).cast();
    ioctl(fd, SIOCSHWTSTAMP, (&mut req as *mut IfReq).cast()).map_err(Some)
}

/// `ioctl(SIOCGHWTSTAMP)`.
pub fn get_hwtstamp(fd: c_int, name: &[u8], config: &mut HwTstampConfig) -> Result<(), IfError> {
    let mut req = ifreq(name).ok_or(None)?;
    req.data.data = (config as *mut HwTstampConfig).cast();
    ioctl(fd, SIOCGHWTSTAMP, (&mut req as *mut IfReq).cast()).map_err(Some)
}

/// `struct ptp_clock_time`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct PtpClockTime {
    sec: i64,
    nsec: u32,
    reserved: u32,
}

impl PtpClockTime {
    fn ts(&self) -> Timespec {
        Timespec { tv_sec: self.sec, tv_nsec: self.nsec as i64 }
    }
}

/// `ioctl(PTP_CLOCK_GETCAPS)` (the capabilities aren't used).
pub fn ptp_clock_getcaps(fd: c_int) -> Result<(), c_int> {
    let mut caps = [0u8; 80];
    ioctl(fd, PTP_CLOCK_GETCAPS, caps.as_mut_ptr().cast())
}

/// `ioctl(PTP_SYS_OFFSET)` of `n` (at most `PTP_MAX_SAMPLES`) readings.
pub fn ptp_sys_offset(fd: c_int, n: usize) -> Result<Vec<[Timespec; 3]>, c_int> {
    #[repr(C)]
    struct SysOffset {
        n_samples: u32,
        rsv: [u32; 3],
        ts: [PtpClockTime; 2 * PTP_MAX_SAMPLES + 1],
    }
    let mut so = SysOffset { n_samples: n as u32, rsv: [0; 3], ts: [PtpClockTime::default(); 2 * PTP_MAX_SAMPLES + 1] };
    ioctl(fd, PTP_SYS_OFFSET, (&mut so as *mut SysOffset).cast())?;
    Ok((0..n).map(|i| [so.ts[i * 2].ts(), so.ts[i * 2 + 1].ts(), so.ts[i * 2 + 2].ts()]).collect())
}

/// `ioctl(PTP_SYS_OFFSET_EXTENDED)` of `n` (at most `PTP_MAX_SAMPLES`) readings.
pub fn ptp_sys_offset_extended(fd: c_int, n: usize) -> Result<Vec<[Timespec; 3]>, c_int> {
    #[repr(C)]
    struct SysOffsetExtended {
        n_samples: u32,
        clockid: i32,
        rsv: [u32; 2],
        ts: [[PtpClockTime; 3]; PTP_MAX_SAMPLES],
    }
    let mut so = SysOffsetExtended {
        n_samples: n as u32,
        clockid: 0,
        rsv: [0; 2],
        ts: [[PtpClockTime::default(); 3]; PTP_MAX_SAMPLES],
    };
    ioctl(fd, PTP_SYS_OFFSET_EXTENDED, (&mut so as *mut SysOffsetExtended).cast())?;
    Ok(so.ts[..n].iter().map(|t| [t[0].ts(), t[1].ts(), t[2].ts()]).collect())
}

/// `ioctl(PTP_SYS_OFFSET_PRECISE)`: the device and realtime timestamps.
pub fn ptp_sys_offset_precise(fd: c_int) -> Result<(Timespec, Timespec), c_int> {
    #[repr(C)]
    struct SysOffsetPrecise {
        device: PtpClockTime,
        sys_realtime: PtpClockTime,
        sys_monoraw: PtpClockTime,
        rsv: [u32; 4],
    }
    let mut so = SysOffsetPrecise {
        device: PtpClockTime::default(),
        sys_realtime: PtpClockTime::default(),
        sys_monoraw: PtpClockTime::default(),
        rsv: [0; 4],
    };
    ioctl(fd, PTP_SYS_OFFSET_PRECISE, (&mut so as *mut SysOffsetPrecise).cast())?;
    Ok((so.device.ts(), so.sys_realtime.ts()))
}

/// `ioctl(PTP_PIN_SETFUNC)` of a zeroed `struct ptp_pin_desc` with the index,
/// function and channel.
pub fn ptp_pin_setfunc(fd: c_int, index: u32, func: u32, chan: u32) -> Result<(), c_int> {
    #[repr(C)]
    struct PinDesc {
        name: [u8; 64],
        index: u32,
        func: u32,
        chan: u32,
        rsv: [u32; 5],
    }
    let mut desc = PinDesc { name: [0; 64], index, func, chan, rsv: [0; 5] };
    ioctl(fd, PTP_PIN_SETFUNC, (&mut desc as *mut PinDesc).cast())
}

/// `ioctl(PTP_EXTTS_REQUEST)` of a zeroed `struct ptp_extts_request` with the
/// channel and flags.
pub fn ptp_extts_request(fd: c_int, index: u32, flags: u32) -> Result<(), c_int> {
    #[repr(C)]
    struct ExttsRequest {
        index: u32,
        flags: u32,
        rsv: [u32; 2],
    }
    let mut req = ExttsRequest { index, flags, rsv: [0; 2] };
    ioctl(fd, PTP_EXTTS_REQUEST, (&mut req as *mut ExttsRequest).cast())
}

/// `ioctl(PTP_MASK_CLEAR_ALL)`.
pub fn ptp_mask_clear_all(fd: c_int) -> Result<(), c_int> {
    ioctl(fd, PTP_MASK_CLEAR_ALL, std::ptr::null_mut())
}

/// `ioctl(PTP_MASK_EN_SINGLE)` of the channel.
pub fn ptp_mask_en_single(fd: c_int, channel: c_int) -> Result<(), c_int> {
    let mut channel = channel;
    ioctl(fd, PTP_MASK_EN_SINGLE, (&mut channel as *mut c_int).cast())
}

/// `struct ptp_extts_event`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct ExttsEvent {
    t: PtpClockTime,
    index: u32,
    flags: u32,
    rsv: [u32; 2],
}

/// `read()` of a `struct ptp_extts_event`: the timestamp and the channel, or
/// `None` if the read didn't return a whole event.
pub fn read_extts_event(fd: c_int) -> Option<(Timespec, c_int)> {
    let mut event = ExttsEvent::default();
    // SAFETY: event is valid for writes of its size.
    let n = unsafe { libc::read(fd, (&mut event as *mut ExttsEvent).cast(), size_of::<ExttsEvent>()) };
    (n == size_of::<ExttsEvent>() as isize).then(|| (event.t.ts(), event.index as c_int))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_kernel() {
        assert_eq!(size_of::<IfReq>(), 40);
        assert_eq!(size_of::<EthtoolTsInfo>(), 44);
        assert_eq!(size_of::<HwTstampConfig>(), 12);
        assert_eq!(size_of::<PtpClockTime>(), 16);
        assert_eq!(size_of::<ExttsEvent>(), 32);
        // 16 and 96 bytes (struct ptp_extts_request and ptp_pin_desc)
        assert_eq!((PTP_EXTTS_REQUEST >> 16) & 0x3fff, 16);
        assert_eq!((PTP_PIN_SETFUNC >> 16) & 0x3fff, 96);
        // The ioctl numbers encode the sizes: 832, 1216 and 64 bytes
        assert_eq!((PTP_SYS_OFFSET >> 16) & 0x3fff, 832);
        assert_eq!((PTP_SYS_OFFSET_EXTENDED >> 16) & 0x3fff, 1216);
        assert_eq!((PTP_SYS_OFFSET_PRECISE >> 16) & 0x3fff, 64);
    }
}
