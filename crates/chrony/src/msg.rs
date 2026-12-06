//! Building messages: C's `printf`-style formatting done piece by piece. Integers and
//! strings format the same in Rust; doubles go through glibc's `snprintf()` with C's
//! own conversion ([`f`]), so their digits are glibc's.

use crate::sys;
use std::ffi::CStr;

/// Concatenate the parts of a message (strings, byte strings and integers) into bytes.
#[macro_export]
macro_rules! msg {
    ($($part:expr),* $(,)?) => {{
        let mut v: Vec<u8> = Vec::new();
        $( $crate::msg::Part::put_into(&$part, &mut v); )*
        v
    }};
}

/// Something that goes into a [`msg!`].
pub trait Part {
    fn put_into(&self, v: &mut Vec<u8>);
}

impl Part for &str {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self.as_bytes());
    }
}

impl Part for String {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self.as_bytes());
    }
}

impl Part for &[u8] {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl Part for Vec<u8> {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl Part for &Vec<u8> {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(self);
    }
}

impl<const N: usize> Part for &[u8; N] {
    fn put_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self[..]);
    }
}

macro_rules! display_part {
    ($($t:ty),*) => {$(
        impl Part for $t {
            fn put_into(&self, v: &mut Vec<u8>) {
                v.extend_from_slice(self.to_string().as_bytes());
            }
        }
    )*};
}
display_part!(i8, u8, i16, u16, i32, u32, i64, u64, usize, isize);

/// A double formatted by glibc with a C format holding one conversion (`c"%.3f"`).
pub fn f(fmt: &CStr, x: f64) -> Vec<u8> {
    sys::format_double(fmt, x)
}

/// What `snprintf(buf, size, ...)` leaves in `buf`: the message cut to `size - 1`
/// bytes.
pub fn cut(mut m: Vec<u8>, size: usize) -> Vec<u8> {
    m.truncate(size.saturating_sub(1));
    m
}

/// `%Ns` (`width` > 0, right-justified) or `%-Ns` (`width` < 0, left-justified).
pub fn pad(s: &[u8], width: i32) -> Vec<u8> {
    let w = width.unsigned_abs() as usize;
    let mut v = Vec::with_capacity(w.max(s.len()));
    if width < 0 {
        v.extend_from_slice(s);
        v.resize(w.max(s.len()), b' ');
    } else {
        v.resize(w.saturating_sub(s.len()), b' ');
        v.extend_from_slice(s);
    }
    v
}

/// `%Nd`: an integer right-justified in `width`.
pub fn d(x: i64, width: usize) -> Vec<u8> {
    format!("{x:>width$}").into_bytes()
}

/// `%x`.
pub fn x(v: u32) -> Vec<u8> {
    format!("{v:x}").into_bytes()
}
