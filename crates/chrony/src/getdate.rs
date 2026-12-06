//! `getdate.y` (as bison 3.8.2 generated `getdate.c`): the date parser of chronyc's
//! `settime`.
//!
//! The LALR tables and the parser skeleton are carried over as generated, so parsing
//! and error handling match by construction. The reference builds this file with
//! `-fwrapv`, so all integer arithmetic here wraps.

use std::ffi::c_int;

const T_AGO: i32 = 258;
const T_DAY: i32 = 259;
const T_DAY_UNIT: i32 = 260;
const T_DAYZONE: i32 = 261;
const T_DST: i32 = 262;
const T_HOUR_UNIT: i32 = 263;
const T_ID: i32 = 264;
const T_MERIDIAN: i32 = 265;
const T_MINUTE_UNIT: i32 = 266;
const T_MONTH: i32 = 267;
const T_MONTH_UNIT: i32 = 268;
const T_SEC_UNIT: i32 = 269;
const T_SNUMBER: i32 = 270;
const T_UNUMBER: i32 = 271;
const T_YEAR_UNIT: i32 = 272;
const T_ZONE: i32 = 273;

const YYEMPTY: i32 = -2;
const YYEOF: i32 = 0;
const YYERROR_TOKEN: i32 = 256;
const YYUNDEF: i32 = 257;

const YYSYMBOL_YYEOF: i32 = 0;
const YYSYMBOL_YYERROR: i32 = 1;

const YYFINAL: i32 = 2;
const YYLAST: i32 = 50;
const YYNTOKENS: i32 = 22;
const YYPACT_NINF: i8 = -20;
const YYINITDEPTH: usize = 200;
const YYMAXDEPTH: usize = 10000;

const MER_AM: i32 = 0;
const MER_PM: i32 = 1;
const MER_24: i32 = 2;

const EPOCH: c_int = 1970;
const TM_YEAR_ORIGIN: c_int = 1900;

/// `YYTRANSLATE()`.
fn yytranslate(x: i32) -> i32 {
    match x {
        0 => 0,
        44 => 20, // ','
        47 => 21, // '/'
        58 => 19, // ':'
        256..=273 => x - 255,
        _ => 2,
    }
}

static YYPACT: [i8; 61] = [
    -20, 0, -20, -19, -20, -20, -20, -20, -13, -20, -20, 30, 15, -20, 14, -20, -20, -20, -20, -20, -20, 19, -20, -20,
    4, -20, -20, -20, -20, -20, -20, -20, -20, -20, -20, -20, -6, -20, -20, 16, -20, 17, 23, -20, -20, 24, -20, -20,
    -20, 27, 28, -20, -20, -20, 29, -20, 32, -8, -20, -20, -20,
];
static YYDEFACT: [i8; 61] = [
    2, 0, 1, 18, 39, 16, 42, 45, 0, 36, 48, 0, 49, 33, 15, 3, 4, 5, 7, 6, 8, 30, 9, 19, 25, 38, 41, 44, 35, 47, 32, 20,
    37, 40, 10, 43, 27, 34, 46, 0, 31, 0, 0, 17, 29, 0, 24, 28, 23, 50, 21, 26, 51, 12, 0, 11, 0, 50, 22, 14, 13,
];
static YYPGOTO: [i8; 11] = [-20, -20, -20, -20, -20, -20, -20, -20, -20, -20, -7];
static YYDEFGOTO: [i8; 11] = [0, 1, 15, 16, 17, 18, 19, 20, 21, 22, 55];
static YYTABLE: [i8; 51] = [
    2, 23, 52, 24, 3, 4, 5, 59, 6, 46, 47, 7, 8, 9, 10, 11, 12, 13, 14, 31, 32, 43, 44, 33, 45, 34, 35, 36, 37, 38, 39,
    48, 40, 49, 41, 25, 42, 52, 26, 50, 51, 27, 53, 28, 29, 57, 54, 30, 58, 56, 60,
];
static YYCHECK: [i8; 51] = [
    0, 20, 10, 16, 4, 5, 6, 15, 8, 15, 16, 11, 12, 13, 14, 15, 16, 17, 18, 4, 5, 7, 3, 8, 20, 10, 11, 12, 13, 14, 15,
    15, 17, 16, 19, 5, 21, 10, 8, 16, 16, 11, 15, 13, 14, 16, 19, 17, 16, 21, 57,
];
static YYR1: [i8; 52] = [
    0, 22, 23, 23, 24, 24, 24, 24, 24, 24, 25, 25, 25, 25, 25, 26, 26, 26, 27, 27, 27, 28, 28, 28, 28, 28, 28, 28, 28,
    29, 29, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 31, 32, 32,
];
static YYR2: [i8; 52] = [
    0, 2, 0, 2, 1, 1, 1, 1, 1, 1, 2, 4, 4, 6, 6, 1, 1, 2, 1, 2, 2, 3, 5, 3, 3, 2, 4, 2, 3, 2, 1, 2, 2, 1, 2, 2, 1, 2,
    2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 1, 1, 0, 1,
];

/// `TABLE`: (name, token, value).
type Table = [(&'static [u8], i32, i32)];

const fn hour(x: i32) -> i32 {
    x * 60
}

static MONTH_DAY_TABLE: &Table = &[
    (b"january", T_MONTH, 1),
    (b"february", T_MONTH, 2),
    (b"march", T_MONTH, 3),
    (b"april", T_MONTH, 4),
    (b"may", T_MONTH, 5),
    (b"june", T_MONTH, 6),
    (b"july", T_MONTH, 7),
    (b"august", T_MONTH, 8),
    (b"september", T_MONTH, 9),
    (b"sept", T_MONTH, 9),
    (b"october", T_MONTH, 10),
    (b"november", T_MONTH, 11),
    (b"december", T_MONTH, 12),
    (b"sunday", T_DAY, 0),
    (b"monday", T_DAY, 1),
    (b"tuesday", T_DAY, 2),
    (b"tues", T_DAY, 2),
    (b"wednesday", T_DAY, 3),
    (b"wednes", T_DAY, 3),
    (b"thursday", T_DAY, 4),
    (b"thur", T_DAY, 4),
    (b"thurs", T_DAY, 4),
    (b"friday", T_DAY, 5),
    (b"saturday", T_DAY, 6),
];

static UNITS_TABLE: &Table = &[
    (b"year", T_YEAR_UNIT, 1),
    (b"month", T_MONTH_UNIT, 1),
    (b"fortnight", T_DAY_UNIT, 14),
    (b"week", T_DAY_UNIT, 7),
    (b"day", T_DAY_UNIT, 1),
    (b"hour", T_HOUR_UNIT, 1),
    (b"minute", T_MINUTE_UNIT, 1),
    (b"min", T_MINUTE_UNIT, 1),
    (b"second", T_SEC_UNIT, 1),
    (b"sec", T_SEC_UNIT, 1),
];

static OTHER_TABLE: &Table = &[
    (b"tomorrow", T_MINUTE_UNIT, 24 * 60),
    (b"yesterday", T_MINUTE_UNIT, -24 * 60),
    (b"today", T_MINUTE_UNIT, 0),
    (b"now", T_MINUTE_UNIT, 0),
    (b"last", T_UNUMBER, -1),
    (b"this", T_MINUTE_UNIT, 0),
    (b"next", T_UNUMBER, 1),
    (b"first", T_UNUMBER, 1),
    (b"third", T_UNUMBER, 3),
    (b"fourth", T_UNUMBER, 4),
    (b"fifth", T_UNUMBER, 5),
    (b"sixth", T_UNUMBER, 6),
    (b"seventh", T_UNUMBER, 7),
    (b"eighth", T_UNUMBER, 8),
    (b"ninth", T_UNUMBER, 9),
    (b"tenth", T_UNUMBER, 10),
    (b"eleventh", T_UNUMBER, 11),
    (b"twelfth", T_UNUMBER, 12),
    (b"ago", T_AGO, 1),
];

static TIMEZONE_TABLE: &Table = &[
    (b"gmt", T_ZONE, hour(0)),
    (b"ut", T_ZONE, hour(0)),
    (b"utc", T_ZONE, hour(0)),
    (b"wet", T_ZONE, hour(0)),
    (b"bst", T_DAYZONE, hour(0)),
    (b"wat", T_ZONE, hour(1)),
    (b"at", T_ZONE, hour(2)),
    (b"ast", T_ZONE, hour(4)),
    (b"adt", T_DAYZONE, hour(4)),
    (b"est", T_ZONE, hour(5)),
    (b"edt", T_DAYZONE, hour(5)),
    (b"cst", T_ZONE, hour(6)),
    (b"cdt", T_DAYZONE, hour(6)),
    (b"mst", T_ZONE, hour(7)),
    (b"mdt", T_DAYZONE, hour(7)),
    (b"pst", T_ZONE, hour(8)),
    (b"pdt", T_DAYZONE, hour(8)),
    (b"yst", T_ZONE, hour(9)),
    (b"ydt", T_DAYZONE, hour(9)),
    (b"hst", T_ZONE, hour(10)),
    (b"hdt", T_DAYZONE, hour(10)),
    (b"cat", T_ZONE, hour(10)),
    (b"ahst", T_ZONE, hour(10)),
    (b"nt", T_ZONE, hour(11)),
    (b"idlw", T_ZONE, hour(12)),
    (b"cet", T_ZONE, -hour(1)),
    (b"met", T_ZONE, -hour(1)),
    (b"mewt", T_ZONE, -hour(1)),
    (b"mest", T_DAYZONE, -hour(1)),
    (b"mesz", T_DAYZONE, -hour(1)),
    (b"swt", T_ZONE, -hour(1)),
    (b"sst", T_DAYZONE, -hour(1)),
    (b"fwt", T_ZONE, -hour(1)),
    (b"fst", T_DAYZONE, -hour(1)),
    (b"eet", T_ZONE, -hour(2)),
    (b"bt", T_ZONE, -hour(3)),
    (b"zp4", T_ZONE, -hour(4)),
    (b"zp5", T_ZONE, -hour(5)),
    (b"zp6", T_ZONE, -hour(6)),
    (b"wast", T_ZONE, -hour(7)),
    (b"wadt", T_DAYZONE, -hour(7)),
    (b"cct", T_ZONE, -hour(8)),
    (b"jst", T_ZONE, -hour(9)),
    (b"east", T_ZONE, -hour(10)),
    (b"eadt", T_DAYZONE, -hour(10)),
    (b"gst", T_ZONE, -hour(10)),
    (b"nzt", T_ZONE, -hour(12)),
    (b"nzst", T_ZONE, -hour(12)),
    (b"nzdt", T_DAYZONE, -hour(12)),
    (b"idle", T_ZONE, -hour(12)),
];

static MILITARY_TABLE: &Table = &[
    (b"a", T_ZONE, hour(1)),
    (b"b", T_ZONE, hour(2)),
    (b"c", T_ZONE, hour(3)),
    (b"d", T_ZONE, hour(4)),
    (b"e", T_ZONE, hour(5)),
    (b"f", T_ZONE, hour(6)),
    (b"g", T_ZONE, hour(7)),
    (b"h", T_ZONE, hour(8)),
    (b"i", T_ZONE, hour(9)),
    (b"k", T_ZONE, hour(10)),
    (b"l", T_ZONE, hour(11)),
    (b"m", T_ZONE, hour(12)),
    (b"n", T_ZONE, hour(-1)),
    (b"o", T_ZONE, hour(-2)),
    (b"p", T_ZONE, hour(-3)),
    (b"q", T_ZONE, hour(-4)),
    (b"r", T_ZONE, hour(-5)),
    (b"s", T_ZONE, hour(-6)),
    (b"t", T_ZONE, hour(-7)),
    (b"u", T_ZONE, hour(-8)),
    (b"v", T_ZONE, hour(-9)),
    (b"w", T_ZONE, hour(-10)),
    (b"x", T_ZONE, hour(-11)),
    (b"y", T_ZONE, hour(-12)),
    (b"z", T_ZONE, hour(0)),
];

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

fn is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

/// The parser's globals (`yyInput`, `yyHaveDate`, ...).
#[derive(Default)]
struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    lval: i32,
    day_ordinal: i32,
    day_number: i32,
    have_date: i32,
    have_day: i32,
    have_rel: i32,
    have_time: i32,
    have_zone: i32,
    timezone: i32,
    day: i32,
    hour: i32,
    minutes: i32,
    month: i32,
    seconds: i32,
    year: i32,
    meridian: i32,
    rel_day: i32,
    rel_hour: i32,
    rel_minutes: i32,
    rel_month: i32,
    rel_seconds: i32,
    rel_year: i32,
}

/// A NUL-terminated buffer for `LookupWord()`, which edits it in place.
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

fn lookup(table: &Table, word: &[u8]) -> Option<(i32, i32)> {
    table.iter().find(|e| e.0 == word).map(|e| (e.1, e.2))
}

impl Parser<'_> {
    /// `*yyInput`, with the string's terminating NUL.
    fn at(&self, i: usize) -> u8 {
        self.input.get(i).copied().unwrap_or(0)
    }

    /// `LookupWord()`.
    fn lookup_word(&mut self, buff: &mut [u8; 20]) -> i32 {
        // Make it lowercase.
        for c in buff.iter_mut() {
            if *c == 0 {
                break;
            }
            c.make_ascii_lowercase();
        }
        let word = cstr(buff);
        if word == b"am" || word == b"a.m." {
            self.lval = MER_AM;
            return T_MERIDIAN;
        }
        if word == b"pm" || word == b"p.m." {
            self.lval = MER_PM;
            return T_MERIDIAN;
        }

        // See if we have an abbreviation for a month.
        let abbrev = if word.len() == 3 {
            true
        } else if word.len() == 4 && word[3] == b'.' {
            buff[3] = 0;
            true
        } else {
            false
        };
        let word = cstr(buff).to_vec();
        for &(name, t, v) in MONTH_DAY_TABLE {
            // strncmp(buff, name, 3) == 0: names are 3 or more bytes, so this is
            // a match of the first three.
            let hit = if abbrev { word.len() >= 3 && word[..3] == name[..3] } else { word == name };
            if hit {
                self.lval = v;
                return t;
            }
        }

        if let Some((t, v)) = lookup(TIMEZONE_TABLE, &word) {
            self.lval = v;
            return t;
        }

        if word == b"dst" {
            return T_DST;
        }

        if let Some((t, v)) = lookup(UNITS_TABLE, &word) {
            self.lval = v;
            return t;
        }

        // Strip off any plural and try the units table again.
        if word.last() == Some(&b's')
            && let Some((t, v)) = lookup(UNITS_TABLE, &word[..word.len() - 1])
        {
            self.lval = v;
            return t;
        }

        if let Some((t, v)) = lookup(OTHER_TABLE, &word) {
            self.lval = v;
            return t;
        }

        // Military timezones.
        if word.len() == 1
            && is_alpha(word[0])
            && let Some((t, v)) = lookup(MILITARY_TABLE, &word)
        {
            self.lval = v;
            return t;
        }

        // Drop out any periods and try the timezone table again.
        let stripped: Vec<u8> = word.iter().copied().filter(|&c| c != b'.').collect();
        if stripped.len() != word.len()
            && let Some((t, v)) = lookup(TIMEZONE_TABLE, &stripped)
        {
            self.lval = v;
            return t;
        }

        T_ID
    }

    /// `yylex()`.
    fn lex(&mut self) -> i32 {
        loop {
            while is_space(self.at(self.pos)) {
                self.pos += 1;
            }

            let mut c = self.at(self.pos);
            if is_digit(c) || c == b'-' || c == b'+' {
                let sign;
                if c == b'-' || c == b'+' {
                    sign = if c == b'-' { -1 } else { 1 };
                    self.pos += 1;
                    if !is_digit(self.at(self.pos)) {
                        // skip the '-' sign
                        continue;
                    }
                } else {
                    sign = 0;
                }
                self.lval = 0;
                loop {
                    c = self.at(self.pos);
                    self.pos += 1;
                    if !is_digit(c) {
                        break;
                    }
                    self.lval = self.lval.wrapping_mul(10).wrapping_add(c as i32 - b'0' as i32);
                }
                self.pos -= 1;
                if sign < 0 {
                    self.lval = self.lval.wrapping_neg();
                }
                return if sign != 0 { T_SNUMBER } else { T_UNUMBER };
            }

            if is_alpha(c) {
                let mut buff = [0u8; 20];
                let mut p = 0;
                loop {
                    c = self.at(self.pos);
                    self.pos += 1;
                    if !(is_alpha(c) || c == b'.') {
                        break;
                    }
                    if p < buff.len() - 1 {
                        buff[p] = c;
                        p += 1;
                    }
                }
                self.pos -= 1;
                return self.lookup_word(&mut buff);
            }

            if c != b'(' {
                self.pos += 1;
                // QUIRK: the byte is returned as a (signed) char, so one of 0x80 and
                // up is negative, and ends the input like the NUL.
                return c as i8 as i32;
            }

            let mut count = 0;
            loop {
                c = self.at(self.pos);
                self.pos += 1;
                if c == 0 {
                    return 0;
                }
                if c == b'(' {
                    count += 1;
                } else if c == b')' {
                    count -= 1;
                }
                if count <= 0 {
                    break;
                }
            }
        }
    }

    /// The semantic actions of the rules.
    fn action(&mut self, rule: i32, vs: &[i32], yyval: &mut i32) {
        // $k of a rule of n symbols: vs[top - (n - k)].
        let top = vs.len() - 1;
        let v = |back: usize| vs[top - back];
        // `$4 < 0 ? -$4 % 100 + (-$4 / 100) * 60 : - ($4 % 100 + ($4 / 100) * 60)`.
        // QUIRK: with -fwrapv, -INT_MIN is INT_MIN, but the reference build (gcc -O3)
        // folds `(-$4) / 100` into `-($4 / 100)`, which differs only there:
        // INT_MIN gives -48 + 21474836 * 60 = 1288490112.
        let tz = |n: i32| {
            if n < 0 {
                n.wrapping_neg().wrapping_rem(100).wrapping_add((n / 100).wrapping_neg().wrapping_mul(60))
            } else {
                n.wrapping_rem(100).wrapping_add(n.wrapping_div(100).wrapping_mul(60)).wrapping_neg()
            }
        };
        match rule {
            4 => self.have_time += 1,
            5 => self.have_zone += 1,
            6 => self.have_date += 1,
            7 => self.have_day += 1,
            8 => self.have_rel += 1,
            10 => {
                self.hour = v(1);
                self.minutes = 0;
                self.seconds = 0;
                self.meridian = v(0);
            }
            11 => {
                self.hour = v(3);
                self.minutes = v(1);
                self.seconds = 0;
                self.meridian = v(0);
            }
            12 => {
                self.hour = v(3);
                self.minutes = v(1);
                self.meridian = MER_24;
                self.have_zone += 1;
                self.timezone = tz(v(0));
            }
            13 => {
                self.hour = v(5);
                self.minutes = v(3);
                self.seconds = v(1);
                self.meridian = v(0);
            }
            14 => {
                self.hour = v(5);
                self.minutes = v(3);
                self.seconds = v(1);
                self.meridian = MER_24;
                self.have_zone += 1;
                self.timezone = tz(v(0));
            }
            15 => self.timezone = v(0),
            16 => self.timezone = v(0).wrapping_sub(60),
            17 => self.timezone = v(1).wrapping_sub(60),
            18 => {
                self.day_ordinal = 1;
                self.day_number = v(0);
            }
            19 => {
                self.day_ordinal = 1;
                self.day_number = v(1);
            }
            20 => {
                self.day_ordinal = v(1);
                self.day_number = v(0);
            }
            21 => {
                self.month = v(2);
                self.day = v(0);
            }
            22 => {
                if v(4) >= 1000 {
                    self.year = v(4);
                    self.month = v(2);
                    self.day = v(0);
                } else {
                    self.month = v(4);
                    self.day = v(2);
                    self.year = v(0);
                }
            }
            23 => {
                self.year = v(2);
                self.month = v(1).wrapping_neg();
                self.day = v(0).wrapping_neg();
            }
            24 => {
                self.day = v(2);
                self.month = v(1);
                self.year = v(0).wrapping_neg();
            }
            25 => {
                self.month = v(1);
                self.day = v(0);
            }
            26 => {
                self.month = v(3);
                self.day = v(2);
                self.year = v(0);
            }
            27 => {
                self.month = v(0);
                self.day = v(1);
            }
            28 => {
                self.month = v(1);
                self.day = v(2);
                self.year = v(0);
            }
            29 => {
                self.rel_seconds = self.rel_seconds.wrapping_neg();
                self.rel_minutes = self.rel_minutes.wrapping_neg();
                self.rel_hour = self.rel_hour.wrapping_neg();
                self.rel_day = self.rel_day.wrapping_neg();
                self.rel_month = self.rel_month.wrapping_neg();
                self.rel_year = self.rel_year.wrapping_neg();
            }
            31 | 32 => self.rel_year = self.rel_year.wrapping_add(v(1).wrapping_mul(v(0))),
            33 => self.rel_year = self.rel_year.wrapping_add(v(0)),
            34 | 35 => self.rel_month = self.rel_month.wrapping_add(v(1).wrapping_mul(v(0))),
            36 => self.rel_month = self.rel_month.wrapping_add(v(0)),
            37 | 38 => self.rel_day = self.rel_day.wrapping_add(v(1).wrapping_mul(v(0))),
            39 => self.rel_day = self.rel_day.wrapping_add(v(0)),
            40 | 41 => self.rel_hour = self.rel_hour.wrapping_add(v(1).wrapping_mul(v(0))),
            42 => self.rel_hour = self.rel_hour.wrapping_add(v(0)),
            43 | 44 => self.rel_minutes = self.rel_minutes.wrapping_add(v(1).wrapping_mul(v(0))),
            45 => self.rel_minutes = self.rel_minutes.wrapping_add(v(0)),
            46 | 47 => self.rel_seconds = self.rel_seconds.wrapping_add(v(1).wrapping_mul(v(0))),
            48 => self.rel_seconds = self.rel_seconds.wrapping_add(v(0)),
            49 => {
                let n = v(0);
                if self.have_time != 0 && self.have_date != 0 && self.have_rel == 0 {
                    self.year = n;
                } else if n > 10000 {
                    self.have_date += 1;
                    self.day = n % 100;
                    self.month = (n / 100) % 100;
                    self.year = n / 10000;
                } else {
                    self.have_time += 1;
                    if n < 100 {
                        self.hour = n;
                        self.minutes = 0;
                    } else {
                        self.hour = n / 100;
                        self.minutes = n % 100;
                    }
                    self.seconds = 0;
                    self.meridian = MER_24;
                }
            }
            50 => *yyval = MER_24,
            51 => *yyval = v(0),
            _ => {}
        }
    }

    /// `yyparse()`: 0 on success, 1 on a syntax error, 2 when out of stack.
    fn parse(&mut self) -> i32 {
        enum L {
            NewState,
            SetState,
            Backup,
            Default,
            Reduce,
            ErrLab,
            ErrLab1,
            Accept,
            Abort,
            Exhausted,
        }
        let mut state: i32 = 0;
        let mut errstatus = 0;
        let mut ss: Vec<i32> = Vec::with_capacity(YYINITDEPTH);
        let mut vs: Vec<i32> = Vec::with_capacity(YYINITDEPTH);
        let mut stacksize = YYINITDEPTH;
        let mut yyn: i32 = 0;
        let mut token: i32;
        let mut yychar = YYEMPTY;
        // The bottom value slot, as yyvsp starts at yyvsa[0].
        vs.push(0);
        let mut l = L::SetState;
        loop {
            l = match l {
                // yynewstate: SetState pushes the state.
                L::NewState => L::SetState,
                L::SetState => {
                    ss.push(state);
                    if ss.len() >= stacksize {
                        if YYMAXDEPTH <= stacksize {
                            L::Exhausted
                        } else {
                            stacksize = (stacksize * 2).min(YYMAXDEPTH);
                            if ss.len() >= stacksize {
                                L::Abort
                            } else if state == YYFINAL {
                                L::Accept
                            } else {
                                L::Backup
                            }
                        }
                    } else if state == YYFINAL {
                        L::Accept
                    } else {
                        L::Backup
                    }
                }
                L::Backup => {
                    yyn = YYPACT[state as usize] as i32;
                    if yyn == YYPACT_NINF as i32 {
                        L::Default
                    } else {
                        if yychar == YYEMPTY {
                            yychar = self.lex();
                        }
                        if yychar <= YYEOF {
                            yychar = YYEOF;
                            token = YYSYMBOL_YYEOF;
                        } else if yychar == YYERROR_TOKEN {
                            yychar = YYUNDEF;
                            l = L::ErrLab1;
                            continue;
                        } else {
                            token = yytranslate(yychar);
                        }
                        yyn += token;
                        if !(0..=YYLAST).contains(&yyn) || YYCHECK[yyn as usize] as i32 != token {
                            L::Default
                        } else {
                            yyn = YYTABLE[yyn as usize] as i32;
                            if yyn <= 0 {
                                yyn = -yyn;
                                L::Reduce
                            } else {
                                if errstatus > 0 {
                                    errstatus -= 1;
                                }
                                state = yyn;
                                vs.push(self.lval);
                                yychar = YYEMPTY;
                                L::NewState
                            }
                        }
                    }
                }
                L::Default => {
                    yyn = YYDEFACT[state as usize] as i32;
                    if yyn == 0 { L::ErrLab } else { L::Reduce }
                }
                L::Reduce => {
                    let len = YYR2[yyn as usize] as usize;
                    // yyval = yyvsp[1-yylen]: for an empty rule, the slot above the
                    // top, whatever it holds; no action here reads that value.
                    let mut yyval = if len > 0 { vs[vs.len() - len] } else { 0 };
                    self.action(yyn, &vs, &mut yyval);
                    vs.truncate(vs.len() - len);
                    ss.truncate(ss.len() - len);
                    vs.push(yyval);
                    let lhs = YYR1[yyn as usize] as i32 - YYNTOKENS;
                    let top = *ss.last().unwrap();
                    let i = YYPGOTO[lhs as usize] as i32 + top;
                    state = if (0..=YYLAST).contains(&i) && YYCHECK[i as usize] as i32 == top {
                        YYTABLE[i as usize] as i32
                    } else {
                        YYDEFGOTO[lhs as usize] as i32
                    };
                    L::NewState
                }
                L::ErrLab => {
                    // yyerror() does nothing.
                    if errstatus == 3 {
                        if yychar <= YYEOF {
                            if yychar == YYEOF {
                                l = L::Abort;
                                continue;
                            }
                        } else {
                            yychar = YYEMPTY;
                        }
                    }
                    L::ErrLab1
                }
                L::ErrLab1 => {
                    errstatus = 3;
                    let mut next = None;
                    loop {
                        yyn = YYPACT[state as usize] as i32;
                        if yyn != YYPACT_NINF as i32 {
                            yyn += YYSYMBOL_YYERROR;
                            if (0..=YYLAST).contains(&yyn) && YYCHECK[yyn as usize] as i32 == YYSYMBOL_YYERROR {
                                yyn = YYTABLE[yyn as usize] as i32;
                                if 0 < yyn {
                                    break;
                                }
                            }
                        }
                        if ss.len() == 1 {
                            next = Some(L::Abort);
                            break;
                        }
                        ss.pop();
                        vs.pop();
                        state = *ss.last().unwrap();
                    }
                    match next {
                        Some(n) => n,
                        None => {
                            vs.push(self.lval);
                            state = yyn;
                            L::NewState
                        }
                    }
                }
                L::Accept => return 0,
                L::Abort => return 1,
                L::Exhausted => return 2,
            };
        }
    }
}

/// `ToHour()`.
fn to_hour(hours: i32, meridian: i32) -> i32 {
    match meridian {
        MER_24 => {
            if !(0..=23).contains(&hours) {
                return -1;
            }
            hours
        }
        MER_AM => {
            if !(1..=12).contains(&hours) {
                return -1;
            }
            if hours == 12 { 0 } else { hours }
        }
        MER_PM => {
            if !(1..=12).contains(&hours) {
                return -1;
            }
            (if hours == 12 { 0 } else { hours }) + 12
        }
        _ => std::process::abort(),
    }
}

/// `ToYear()`.
fn to_year(mut year: i32) -> i32 {
    if year < 0 {
        year = year.wrapping_neg();
    }
    // XPG4 suggests that years 00-68 map to 2000-2068, and
    // years 69-99 map to 1969-1999.
    if year < 69 {
        year = year.wrapping_add(2000);
    } else if year < 100 {
        year += 1900;
    }
    year
}

/// `difftm()`: A - B, in seconds.
fn difftm(a: &libc::tm, b: &libc::tm) -> i64 {
    let ay = a.tm_year.wrapping_add(TM_YEAR_ORIGIN - 1);
    let by = b.tm_year.wrapping_add(TM_YEAR_ORIGIN - 1);
    let days: i64 = (a.tm_yday - b.tm_yday)
        .wrapping_add((ay >> 2) - (by >> 2))
        .wrapping_sub(ay / 100 - by / 100)
        .wrapping_add(((ay / 100) >> 2) - ((by / 100) >> 2)) as i64
        + (ay as i64 - by as i64) * 365;
    60i64
        .wrapping_mul(
            60i64
                .wrapping_mul(24i64.wrapping_mul(days).wrapping_add((a.tm_hour - b.tm_hour) as i64))
                .wrapping_add((a.tm_min - b.tm_min) as i64),
        )
        .wrapping_add((a.tm_sec - b.tm_sec) as i64)
}

fn mktime(tm: &mut libc::tm) -> libc::time_t {
    // SAFETY: tm is a valid struct tm.
    unsafe { libc::mktime(tm) }
}

/// `get_date()`: the time `p` (a C string: it ends at a NUL, if any) names, relative
/// to `now` (the current time if `None`), or -1.
pub fn get_date(p: &[u8], now: Option<libc::time_t>) -> libc::time_t {
    let mut y = Parser { input: cstr(p), ..Default::default() };
    // SAFETY: time() with a null pointer only returns the time.
    let mut start = now.unwrap_or_else(|| unsafe { libc::time(std::ptr::null_mut()) });
    // SAFETY: localtime() returns null or a pointer to its static struct tm.
    let tmp = unsafe { libc::localtime(&start) };
    if tmp.is_null() {
        return -1;
    }
    // SAFETY: not null.
    let tmp = unsafe { *tmp };
    y.year = tmp.tm_year.wrapping_add(TM_YEAR_ORIGIN);
    y.month = tmp.tm_mon + 1;
    y.day = tmp.tm_mday;
    y.hour = tmp.tm_hour;
    y.minutes = tmp.tm_min;
    y.seconds = tmp.tm_sec;
    // SAFETY: all zeros is a valid struct tm.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_isdst = tmp.tm_isdst;
    y.meridian = MER_24;

    if y.parse() != 0 || y.have_time > 1 || y.have_zone > 1 || y.have_date > 1 || y.have_day > 1 {
        return -1;
    }

    tm.tm_year = to_year(y.year).wrapping_sub(TM_YEAR_ORIGIN).wrapping_add(y.rel_year);
    tm.tm_mon = y.month.wrapping_sub(1).wrapping_add(y.rel_month);
    tm.tm_mday = y.day.wrapping_add(y.rel_day);
    if y.have_time != 0 || (y.have_rel != 0 && y.have_date == 0 && y.have_day == 0) {
        tm.tm_hour = to_hour(y.hour, y.meridian);
        if tm.tm_hour < 0 {
            return -1;
        }
        tm.tm_min = y.minutes;
        tm.tm_sec = y.seconds;
    } else {
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
    }
    tm.tm_hour = tm.tm_hour.wrapping_add(y.rel_hour);
    tm.tm_min = tm.tm_min.wrapping_add(y.rel_minutes);
    tm.tm_sec = tm.tm_sec.wrapping_add(y.rel_seconds);

    // Let mktime deduce tm_isdst if we have an absolute timestamp,
    // or if the relative timestamp mentions days, months, or years.
    if (y.have_date | y.have_day | y.have_time | y.rel_day | y.rel_month | y.rel_year) != 0 {
        tm.tm_isdst = -1;
    }

    let tm0 = tm;

    start = mktime(&mut tm);

    if start == -1 {
        // Guard against falsely reporting errors near the time_t boundaries
        // when parsing times in other time zones.
        if y.have_zone != 0 {
            tm = tm0;
            if tm.tm_year <= EPOCH - TM_YEAR_ORIGIN {
                tm.tm_mday = tm.tm_mday.wrapping_add(1);
                y.timezone = y.timezone.wrapping_sub(24 * 60);
            } else {
                tm.tm_mday = tm.tm_mday.wrapping_sub(1);
                y.timezone = y.timezone.wrapping_add(24 * 60);
            }
            start = mktime(&mut tm);
        }

        if start == -1 {
            return start;
        }
    }

    if y.have_day != 0 && y.have_date == 0 {
        tm.tm_mday = tm.tm_mday.wrapping_add(
            (y.day_number.wrapping_sub(tm.tm_wday).wrapping_add(7) % 7)
                .wrapping_add(7i32.wrapping_mul(y.day_ordinal.wrapping_sub((0 < y.day_ordinal) as i32))),
        );
        start = mktime(&mut tm);
        if start == -1 {
            return start;
        }
    }

    if y.have_zone != 0 {
        // SAFETY: gmtime() returns null or a pointer to its static struct tm.
        let gmt = unsafe { libc::gmtime(&start) };
        if gmt.is_null() {
            return -1;
        }
        // SAFETY: not null.
        let gmt = unsafe { *gmt };
        let delta = (y.timezone as i64).wrapping_mul(60).wrapping_add(difftm(&tm, &gmt));
        if (start.wrapping_add(delta) < start) != (delta < 0) {
            return -1; // time_t overflow
        }
        start = start.wrapping_add(delta);
    }

    start
}
