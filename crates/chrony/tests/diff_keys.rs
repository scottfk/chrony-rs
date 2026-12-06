//! keys.c through the probes: loading a keyfile, and what the KEY_ functions say.

mod common;

use common::{Case, Prog, compare_all};

const KEYS: &str = "# keys
1 MD5 HEX:000102030405060708090A0B0C0D0E0F
2 SHA1 ASCII:short
3 SHA256 HEX:00112233445566778899aabbccddeeff00112233
4 AES128 HEX:000102030405060708090A0B0C0D0E0F
5 AES256 HEX:000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F
6 AES128 HEX:0001
7 BOGUS secret
8 SHA512 plainsecretkey
9 HEX:zz
10 MD5 HEX:zz
11 SHA3-512 ASCII:
3 MD5 dup1
3 SHA1 dup2
12 SHA384 x y
13 RMD160 abcdefghijk
14 TIGER abcdefghijk
x MD5 bad
4294967295 SHA3-224 maxid
15 CAMELLIA128 HEX:000102030405060708090A0B0C0D0E0F
16 SHA3-256 HEX:0
17 SHA3-384 HEX:
  18   sha1   lowercase-type
19 MD5 #notacomment
;20 MD5 commented
";

fn ids() -> Vec<String> {
    let mut v: Vec<String> = (0..=21).map(|i| i.to_string()).collect();
    v.push("4294967295".into());
    v
}

#[test]
fn keys() {
    let mut cases = vec![
        Case::new("keys_all", Prog::Probe).file_mode("k.keys", KEYS, 0o640).arg("keys").arg("k.keys").args(ids()),
        Case::new("keys_world_readable", Prog::Probe)
            .file_mode("k.keys", KEYS, 0o644)
            .arg("keys")
            .arg("k.keys")
            .arg("1"),
        Case::new("keys_group_writable", Prog::Probe)
            .file_mode("k.keys", KEYS, 0o660)
            .arg("keys")
            .arg("k.keys")
            .arg("1"),
        Case::new("keys_missing", Prog::Probe).arg("keys").arg("nonexistent").arg("1"),
        Case::new("keys_unterminated", Prog::Probe)
            .file_mode("k.keys", "1 MD5 abc", 0o600)
            .arg("keys")
            .arg("k.keys")
            .arg("1"),
        Case::new("keys_empty", Prog::Probe).file_mode("k.keys", "", 0o600).arg("keys").arg("k.keys").arg("1"),
        Case::new("keys_dir", Prog::Probe).dir("k.keys", 0o755).arg("keys").arg("k.keys").arg("1"),
    ];
    // Many duplicates: which one a lookup finds is up to glibc's qsort() and bsearch().
    let dups: String = (0..40).map(|i| format!("{} MD5 key{i}\n", 7 - i % 3)).collect();
    cases.push(
        Case::new("keys_duplicates", Prog::Probe)
            .file_mode("k.keys", dups, 0o600)
            .arg("keys")
            .arg("k.keys")
            .args(["5", "6", "7"]),
    );
    // A long line is split by fgets() into two.
    let long = format!("1 MD5 {}\n2 MD5 x\n", "a".repeat(2100));
    cases.push(
        Case::new("keys_long_line", Prog::Probe)
            .file_mode("k.keys", long, 0o600)
            .arg("keys")
            .arg("k.keys")
            .args(["1", "2"]),
    );
    compare_all(&cases);
}
