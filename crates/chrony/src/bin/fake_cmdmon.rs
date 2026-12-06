//! A test tool, not installed: a scripted stand-in for chronyd's command socket, to
//! run chronyc against in the differential tests.
//!
//! `fake-cmdmon SCRIPT PROGRAM [ARG]...` binds the sockets the script names, runs
//! PROGRAM with its arguments (stdin, stdout and stderr shared), answers each request
//! it gets as the script's next line says, and exits with PROGRAM's status. Every
//! request is logged to `server.log` in the current directory, without its sequence
//! number (which chronyc picks at random), so the C and Rust clients' logs compare.
//!
//! Script lines (blank ones and `#` comments are skipped):
//!
//! - `unix PATH`: listen on a Unix datagram socket at PATH.
//! - `udp ADDRESS PORT`: listen on UDP (the loopback interface is brought up).
//! - `answer PACKET [; PACKET]...`: the response to the next request, one or more
//!   packets, where a PACKET is
//!   - `drop`: nothing,
//!   - `raw HEX`: those bytes,
//!   - `rpy STATUS TYPE [HEX] [OPTION]...`: a reply with that status and reply type,
//!     the data HEX (zeros if none) and as long as its type's length (`PKL_ReplyLength`)
//!     or its data, whichever is longer. OPTIONs change the header or length:
//!     `version=N`, `type=N` (`pkt_type`), `res1=N`, `res2=N`, `cmd=N`, `seq=bad`,
//!     `len=N` (bytes sent, header included).
//!
//! - `default PACKET [; PACKET]...`: the response to requests after the last `answer`
//!   (without one, `rpy 3 1`: 502 Invalid command).

use chrony::candm::*;
use chrony::pktlength;
use std::io::Write;
use std::os::unix::net::UnixDatagram;
use std::process::{Command, ExitCode};

enum Packet {
    Drop,
    Raw(Vec<u8>),
    Rpy { status: u16, reply: u16, data: Vec<u8>, opts: Vec<(String, String)> },
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

fn to_hex(b: &[u8]) -> String {
    b.chunks(4).map(|c| c.iter().map(|x| format!("{x:02x}")).collect::<String>()).collect::<Vec<_>>().join(" ")
}

fn num(s: &str) -> i64 {
    if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).expect("number")
    } else {
        s.parse().expect("number")
    }
}

fn parse_packet(s: &str) -> Packet {
    let words: Vec<&str> = s.split_whitespace().collect();
    match words.first().copied() {
        Some("drop") | None => Packet::Drop,
        Some("raw") => Packet::Raw(hex(&words[1..].concat())),
        Some("rpy") => {
            let status = num(words[1]) as u16;
            let reply = num(words[2]) as u16;
            let mut data = Vec::new();
            let mut opts = Vec::new();
            for w in &words[3..] {
                if let Some((k, v)) = w.split_once('=') {
                    opts.push((k.to_string(), v.to_string()));
                } else {
                    data.extend(hex(w));
                }
            }
            Packet::Rpy { status, reply, data, opts }
        }
        Some(w) => panic!("unknown packet {w}"),
    }
}

/// The bytes of a reply to `req`.
fn build(req: &CmdRequest, p: &Packet) -> Option<Vec<u8>> {
    match p {
        Packet::Drop => None,
        Packet::Raw(b) => Some(b.clone()),
        Packet::Rpy { status, reply, data, opts } => {
            let mut r = CmdReply::zeroed();
            r.version = req.version;
            r.pkt_type = PKT_TYPE_CMD_REPLY;
            r.command = req.command;
            r.reply = reply.to_be();
            r.status = status.to_be();
            r.sequence = req.sequence;
            let n = data.len().min(r.data.len());
            r.data[..n].copy_from_slice(&data[..n]);
            let mut len = (pktlength::reply_length(&r) as usize).max(RPY_HEADER_LENGTH + n);
            for (k, v) in opts {
                if k == "seq" {
                    r.sequence = !req.sequence;
                    continue;
                }
                let v = num(v);
                match k.as_str() {
                    "version" => r.version = v as u8,
                    "type" => r.pkt_type = v as u8,
                    "res1" => r.res1 = v as u8,
                    "res2" => r.res2 = v as u8,
                    "cmd" => r.command = (v as u16).to_be(),
                    "len" => len = v as usize,
                    _ => panic!("unknown option {k}"),
                }
            }
            let b = r.as_bytes();
            Some(b[..len.min(b.len())].to_vec())
        }
    }
}

/// Bring the loopback interface up (we're root in the test's network namespace).
fn loopback_up() {
    // SAFETY: an ioctl on a socket with a zeroed ifreq naming "lo".
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (d, s) in ifr.ifr_name.iter_mut().zip(b"lo") {
            *d = *s as libc::c_char;
        }
        libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifr);
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        libc::ioctl(fd, libc::SIOCSIFFLAGS, &mut ifr);
        libc::close(fd);
    }
}

/// Sends a reply to where the request came from.
type ReplyTo = Box<dyn Fn(&[u8])>;

enum Sock {
    Unix(UnixDatagram),
    Udp(std::net::UdpSocket),
}

impl Sock {
    fn fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        match self {
            Sock::Unix(s) => s.as_raw_fd(),
            Sock::Udp(s) => s.as_raw_fd(),
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let script = std::fs::read_to_string(&args[1]).expect("script");
    let mut socks = Vec::new();
    let mut answers = std::collections::VecDeque::new();
    let mut default = None;
    for line in script.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "unix" => {
                let _ = std::fs::remove_file(rest);
                socks.push(Sock::Unix(UnixDatagram::bind(rest).expect("bind unix")));
            }
            "udp" => {
                loopback_up();
                let (a, p) = rest.split_once(' ').expect("udp ADDRESS PORT");
                let addr: std::net::IpAddr = a.parse().expect("address");
                socks.push(Sock::Udp(std::net::UdpSocket::bind((addr, p.parse::<u16>().unwrap())).expect("bind udp")));
            }
            "answer" => answers.push_back(rest.split(';').map(parse_packet).collect::<Vec<_>>()),
            "default" => default = Some(rest.to_string()),
            _ => panic!("unknown script line {line}"),
        }
    }

    let mut log = std::fs::File::create("server.log").expect("server.log");
    let mut child = Command::new(&args[2]).args(&args[3..]).spawn().expect("program");

    loop {
        if let Some(st) = child.try_wait().unwrap() {
            use std::os::unix::process::ExitStatusExt;
            let code = st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0));
            return ExitCode::from(code as u8);
        }
        let mut fds: Vec<libc::pollfd> =
            socks.iter().map(|s| libc::pollfd { fd: s.fd(), events: libc::POLLIN, revents: 0 }).collect();
        // SAFETY: fds is a valid array of pollfds.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 5) };
        if n <= 0 {
            continue;
        }
        for (i, f) in fds.iter().enumerate() {
            if f.revents & libc::POLLIN == 0 {
                continue;
            }
            let mut buf = [0u8; 2048];
            let (len, reply_to): (usize, ReplyTo) = match &socks[i] {
                Sock::Unix(s) => {
                    let (len, from) = s.recv_from(&mut buf).expect("recv");
                    let path = from.as_pathname().map(|p| p.to_path_buf());
                    let s = s.try_clone().unwrap();
                    (
                        len,
                        Box::new(move |b: &[u8]| {
                            if let Some(p) = &path {
                                let _ = s.send_to(b, p);
                            }
                        }),
                    )
                }
                Sock::Udp(s) => {
                    let (len, from) = s.recv_from(&mut buf).expect("recv");
                    let s = s.try_clone().unwrap();
                    (
                        len,
                        Box::new(move |b: &[u8]| {
                            let _ = s.send_to(b, from);
                        }),
                    )
                }
            };
            let req = CmdRequest::from_bytes(&buf[..len]);
            let body = if len > REQ_HEADER_LENGTH { &buf[REQ_HEADER_LENGTH..len] } else { &[][..] };
            writeln!(
                log,
                "v{} type={} res={},{} cmd={} attempt={} pad={},{} len={} data={}",
                req.version,
                req.pkt_type,
                req.res1,
                req.res2,
                u16::from_be(req.command),
                u16::from_be(req.attempt),
                req.pad1,
                req.pad2,
                len,
                to_hex(body)
            )
            .unwrap();
            let packets = answers.pop_front().unwrap_or_else(|| match &default {
                Some(d) => d.split(';').map(parse_packet).collect(),
                None => vec![Packet::Rpy { status: STT_INVALID, reply: RPY_NULL, data: vec![], opts: vec![] }],
            });
            for p in &packets {
                if let Some(b) = build(&req, p) {
                    reply_to(&b);
                }
            }
        }
    }
}
