//! C's conversions where Rust's differ: a double converted to an integer type that
//! can't hold it is undefined behavior in C, and x86-64 GCC code gives what the
//! `cvttsd2si` instruction gives (the "integer indefinite" value, the type's minimum,
//! for NaN and out-of-range values), where Rust's `as` saturates. chrony's code
//! converts unchecked in many places, so the port goes through these.
//!
//! The reference is built for a CPU without AVX-512, so conversions to unsigned
//! 32-bit types are 64-bit `cvttsd2si` truncated, as here.

/// `(int)d`.
pub fn f64_to_i32(d: f64) -> i32 {
    if d.is_nan() || d >= 2147483648.0 || d <= -2147483649.0 { i32::MIN } else { d as i32 }
}

/// `(int64_t)d` (also `time_t`, `long`).
pub fn f64_to_i64(d: f64) -> i64 {
    if d.is_nan() || d >= 9223372036854775808.0 || d < -9223372036854775808.0 { i64::MIN } else { d as i64 }
}

/// `(uint32_t)d`: converted to 64 bits, then truncated.
pub fn f64_to_u32(d: f64) -> u32 {
    f64_to_i64(d) as u32
}

/// `MIN(x, y)` for doubles: `x < y ? x : y`.
pub fn min(x: f64, y: f64) -> f64 {
    if x < y { x } else { y }
}

/// `MAX(x, y)` for doubles: `x > y ? x : y`.
pub fn max(x: f64, y: f64) -> f64 {
    if x > y { x } else { y }
}

/// `CLAMP(lo, x, hi)` = `MAX(lo, MIN(x, hi))` (a NaN `x` gives `hi`).
pub fn clamp(lo: f64, x: f64, hi: f64) -> f64 {
    max(lo, min(x, hi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indefinite() {
        assert_eq!(f64_to_i32(f64::NAN), i32::MIN);
        assert_eq!(f64_to_i32(3e9), i32::MIN);
        assert_eq!(f64_to_i32(-2147483648.9), i32::MIN);
        assert_eq!(f64_to_i32(-2147483649.0), i32::MIN);
        assert_eq!(f64_to_i32(2147483647.9), i32::MAX);
        assert_eq!(f64_to_i64(1e19), i64::MIN);
        assert_eq!(f64_to_u32(4294967295.5), u32::MAX);
        assert_eq!(f64_to_u32(4294967296.0), 0);
        assert_eq!(clamp(0.0, f64::NAN, 1.0), 1.0);
    }
}
