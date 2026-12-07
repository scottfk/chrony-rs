//! The Linux RTC ioctls and interrupt reads of `rtc_linux.c`. `struct rtc_time` is
//! the kernel's: the first nine fields of `struct tm`, in its order.

use libc::{c_int, c_ulong};

/// `struct rtc_time`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtcTime {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
}

pub const RTC_UIE_ON: c_ulong = 0x7003;
pub const RTC_UIE_OFF: c_ulong = 0x7004;
pub const RTC_RD_TIME: c_ulong = 0x8024_7009;
pub const RTC_SET_TIME: c_ulong = 0x4024_700a;

/// The update interrupt flag in the data read from the device.
pub const RTC_UF: c_ulong = 0x10;

fn ioctl(fd: c_int, request: c_ulong, arg: *mut libc::c_void) -> Result<(), c_int> {
    // SAFETY: the callers pass a null argument or a pointer to a struct rtc_time,
    // as the request takes.
    if unsafe { libc::ioctl(fd, request, arg) } < 0 { Err(crate::sys::errno()) } else { Ok(()) }
}

/// `ioctl(fd, RTC_UIE_ON or RTC_UIE_OFF, 0)`.
pub fn switch_interrupt(fd: c_int, on: bool) -> Result<(), c_int> {
    ioctl(fd, if on { RTC_UIE_ON } else { RTC_UIE_OFF }, std::ptr::null_mut())
}

/// `ioctl(fd, RTC_RD_TIME, ...)`.
pub fn read_time(fd: c_int) -> Result<RtcTime, c_int> {
    let mut t = RtcTime::default();
    ioctl(fd, RTC_RD_TIME, &mut t as *mut RtcTime as *mut libc::c_void)?;
    Ok(t)
}

/// `ioctl(fd, RTC_SET_TIME, ...)`.
pub fn set_time(fd: c_int, t: &RtcTime) -> Result<(), c_int> {
    let mut t = *t;
    ioctl(fd, RTC_SET_TIME, &mut t as *mut RtcTime as *mut libc::c_void)
}

/// `read(fd, &data, sizeof (unsigned long))`: the interrupt data.
pub fn read_data(fd: c_int) -> Result<c_ulong, c_int> {
    let mut data: c_ulong = 0;
    // SAFETY: data is a valid buffer of the size passed.
    let n = unsafe { libc::read(fd, &mut data as *mut c_ulong as *mut libc::c_void, size_of::<c_ulong>()) };
    if n < 0 { Err(crate::sys::errno()) } else { Ok(data) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request numbers encode the size of struct rtc_time.
    #[test]
    fn rtc_time_size() {
        assert_eq!(size_of::<RtcTime>(), 36);
        assert_eq!((RTC_RD_TIME >> 16) & 0x3fff, size_of::<RtcTime>() as c_ulong);
        assert_eq!((RTC_SET_TIME >> 16) & 0x3fff, size_of::<RtcTime>() as c_ulong);
    }
}
