//! The System V shared memory segment of the SHM refclock (`refclock_shm.c`), in the
//! layout NTP's `refclock_shm` and its writers (gpsd, ...) share.

use libc::{c_int, time_t};

/// `SHMKEY`: the key of segment 0 ("NTP0").
pub const SHMKEY: libc::key_t = 0x4e545030;

/// `struct shmTime`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ShmTime {
    pub mode: c_int,
    pub count: c_int,
    pub clock_time_stamp_sec: time_t,
    pub clock_time_stamp_usec: c_int,
    pub receive_time_stamp_sec: time_t,
    pub receive_time_stamp_usec: c_int,
    pub leap: c_int,
    pub precision: c_int,
    pub nsamples: c_int,
    pub valid: c_int,
    pub clock_time_stamp_nsec: c_int,
    pub receive_time_stamp_nsec: c_int,
    pub dummy: [c_int; 8],
}

/// An attached segment.
#[derive(Debug)]
pub struct Segment(*mut ShmTime);

/// `shmget(key, sizeof (struct shmTime), IPC_CREAT | perm)` and `shmat()`, or the
/// name of the call that failed and its errno.
pub fn attach(key: libc::key_t, perm: c_int) -> Result<Segment, (&'static str, c_int)> {
    // SAFETY: shmget has no memory-safety preconditions.
    let id = unsafe { libc::shmget(key, size_of::<ShmTime>(), libc::IPC_CREAT | perm) };
    if id == -1 {
        return Err(("shmget", super::errno()));
    }

    // SAFETY: a null address lets the kernel pick where to attach the segment.
    let shm = unsafe { libc::shmat(id, std::ptr::null(), 0) };
    if shm as isize == -1 {
        return Err(("shmat", super::errno()));
    }

    Ok(Segment(shm.cast()))
}

impl Segment {
    /// `t = *shm`: a copy of the whole record.
    pub fn read(&self) -> ShmTime {
        // SAFETY: the segment is attached and at least the size of the record; a
        // writer in another process may change it at any time, which is why the
        // copy is volatile and checked by the count and valid fields.
        unsafe { std::ptr::read_volatile(self.0) }
    }

    /// `shm->count`.
    pub fn count(&self) -> c_int {
        // SAFETY: as in read().
        unsafe { std::ptr::read_volatile(&raw const (*self.0).count) }
    }

    /// `shm->valid = 0`.
    pub fn clear_valid(&self) {
        // SAFETY: as in read().
        unsafe { std::ptr::write_volatile(&raw mut (*self.0).valid, 0) }
    }

    /// `shmdt()`.
    pub fn detach(self) {
        // SAFETY: the segment was attached by attach() and isn't used after this.
        unsafe { libc::shmdt(self.0.cast()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_matches_c() {
        assert_eq!(size_of::<ShmTime>(), 96);
        assert_eq!(std::mem::offset_of!(ShmTime, receive_time_stamp_sec), 24);
        assert_eq!(std::mem::offset_of!(ShmTime, valid), 48);
    }
}
