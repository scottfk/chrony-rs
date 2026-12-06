# Contributing

Thanks for stopping by. This is a personal project, a Rust port of
[chrony](https://chrony-project.org/)'s `chronyd` and `chronyc`, that I tinker with in my
spare time, but contributions are welcome. Here's how things work.

## What this project is

chrony-rs aims to be a **drop-in replacement** for those two programs. Given the same
command line, `chrony.conf`, keys, drift and RTC files, and the same packets from the
network, it should send the same packets, steer the clock the same way, write the same
files and logs, print the same messages and exit the same way. It is not a redesign: if
upstream has an odd edge case, we copy the odd edge case and list it in QUIRKS.md.

The upstream release we track is pinned in `tools/REFERENCE_TAG`, built the way Gentoo
builds it (see the README). Behavior is checked against a build of that release, not
against the documentation or what seems sensible.

## What's useful to contribute

- **Behavior differences.** If chrony-rs does something different from C at the pinned
  release, that's a bug. Please send the command line, the config, what the network
  did (a packet capture is ideal) and both results. A new differential test case or
  simulation scenario is even better.
- **Quirk fixes, as separate changes.** Fixing something listed in QUIRKS.md is welcome,
  but as its own PR that says which quirk it fixes. Ideally it gets fixed upstream too.
- **Reference bumps.** Moving `tools/REFERENCE_TAG` to a newer upstream release, plus the
  fixes needed so the tests pass again.
- **Documentation.** Corrections or additions, especially install notes for other distros.

## What doesn't fit

- **"Improvements" that change behavior quietly.** New directives, changed defaults and
  nicer messages belong upstream in chrony first. Once they ship in a release, we'll
  match them.
- **Arithmetic that isn't the C source's.** Floating-point code is ported operation for
  operation, in the same order, with no `mul_add` and no "equivalent" rewrites: the
  simulation tests compare results bit for bit.
- **New dependencies** without a strong reason. The only outside crate is `libc`; the C
  libraries chrony already uses (GnuTLS, Nettle, libcap, libseccomp, libedit) are
  reached through FFI.
- **`unsafe` outside the `sys` modules.** If you need a new system call or C function,
  add a safe wrapper there.
- **Other operating systems**, Samba's `ntp_signd`, and the NSS or libtomcrypt back ends.

## Building and testing

You need Rust 1.88 or newer (edition 2024). For the tests you also need a C and C++
compiler and the development files of GnuTLS, Nettle, libcap, libseccomp and libedit to
build the upstream reference and clknetsim, plus git, unprivileged user namespaces, and
a subordinate id range of at least 65536 for your user in `/etc/subuid` and
`/etc/subgid`.

```sh
make                # release build
make reference      # build the C reference into ../chrony and clknetsim into ../clknetsim
make check          # build them if needed and run the tests
make clippy         # cargo clippy --all-targets -D warnings
make fmt            # cargo fmt
```

**Before sending a PR, please make sure `make check`, `make clippy` and `make fmt` are
clean.**

### Differential tests

Each case runs the C reference and chrony-rs side by side: either in clknetsim's
simulated network with the same random seed, or in private namespaces with their own
`/etc`, `/var` and fake network peers. The comparison covers everything they do:
packets, clock adjustments, files and logs written, `chronyc` output, syslog and exit
status.

When you fix a difference or change behavior, add cases that cover it, including error
paths and malformed input.

## Code conventions

- **Port, don't paraphrase.** Each function's doc comment names the upstream function it
  ports. Keep the structure close enough to the C that someone can read the two side by
  side.
- **Bytes, not strings.** Config lines, paths and packet fields are `Vec<u8>`/`&[u8]`, as
  they are in C.
- **Bounds before trust.** Every length from the network or a file is checked against
  upstream's limits before it's used.
- **Mark quirks.** Reproduced upstream bugs get a `QUIRK:` comment in the code and a row
  in QUIRKS.md.
- **Every `unsafe` block gets a `// SAFETY:` comment.** The lints enforce this.
- **US-English spelling** in comments, docs and identifiers, except where a name or string
  must match upstream.
- **Script headers.** Shell scripts, C helpers and the Makefile have a changelog comment
  at the top, one line per change: `YYYYMMDD - <description> - <author>`.

## How to submit changes

The repo lives at <https://github.com/scottfk/chrony-rs>.

1. Fork the repo and create a branch.
2. Make your change, with tests.
3. In the PR description, explain **what** changed and **why**.
4. If you bumped or tested against a different upstream release or kernel, say which.

There's no CLA. Contributions are accepted under the project's license (see
[LICENSE](LICENSE)), the same as upstream's.

## Issues

You can open issues for questions, not just bugs. I can't promise a fast response, but I
do read them.

## Code of conduct

Be straightforward and respectful. That's the whole policy. See
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
