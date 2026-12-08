# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261207 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261208 - Pin by masking ::gentoo instead of a version - Claude - scottfk

# net-misc/chrony 4.9 with its two programs, chronyd and chronyc, replaced by
# chrony-rs's (a strict-compatibility Rust port, built live from git).
# Everything else is net-misc/chrony-4.9, built and installed as that ebuild
# does it: the man pages, the example and default configuration, the OpenRC
# and systemd services, the tmpfiles entry and the logrotate file.  chrony-rs
# ports one build, Gentoo's default USE flags (see REQUIRED_USE).  The known
# differences from C are in /usr/share/doc/${PF}/chrony-rs/{QUIRKS,SECURITY}.md.
# Keep Gentoo's builds out with a package.mask of net-misc/chrony::gentoo.
# To go back to C, remove that mask, then emerge -1 =net-misc/chrony-4.9, or
# from a binary package made with quickpkg: emerge -1K --getbinpkg=n
# =net-misc/chrony-4.9 (a quickpkg is unsigned: with
# FEATURES=binpkg-request-signature, add FEATURES=-binpkg-request-signature for
# this emerge).

EAPI=8

MY_P="chrony-4.9"
# chrony-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
RUST_MIN_VER="1.88.0"

inherit cargo edo git-r3 systemd tmpfiles toolchain-funcs

DESCRIPTION="NTP client and server programs (chrony-rs chronyd and chronyc)"
HOMEPAGE="https://github.com/scottfk/chrony-rs https://chrony-project.org/"

EGIT_REPO_URI="https://github.com/scottfk/chrony-rs.git"
SRC_URI="
	https://chrony-project.org/releases/${MY_P}.tar.gz
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The chrony-rs checkout.
RS="${WORKDIR}/chrony-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="GPL-2"
# Dependent crate licenses.
LICENSE+=" || ( Apache-2.0 MIT )"
SLOT="0"
IUSE="+caps +cmdmon debug html libtomcrypt +nettle nss +nts +phc pps +readline +refclock +rtc samba +seccomp +sechash selinux"
# chrony-rs ports chronyd and chronyc as built with these flags: capabilities,
# the command socket, nettle hashes and NTS (GnuTLS), PHC, libedit, reference
# clocks, the RTC, seccomp filters and keys other than MD5; without debug
# logging, NSS or libtomcrypt, PPS or Samba's signd.  html and selinux only add
# documentation and a policy.
REQUIRED_USE="
	caps cmdmon nettle nts phc readline refclock rtc seccomp sechash
	!debug !libtomcrypt !nss !pps !samba
"
# The differential tests need the C build, clknetsim and user namespaces.
RESTRICT="test"

DEPEND="
	dev-libs/libedit
	dev-libs/nettle:=
	net-libs/gnutls:=
	sys-libs/libcap
	sys-libs/libseccomp
"
RDEPEND="
	${DEPEND}
	acct-group/ntp
	acct-user/ntp
	selinux? ( sec-policy/selinux-chronyd )
"
BDEPEND="
	acct-group/ntp
	acct-user/ntp
	html? ( dev-ruby/asciidoctor )
	virtual/pkgconfig
"

PATCHES=(
	"${FILESDIR}"/chrony-4.8-pool-vendor-gentoo.patch
	"${FILESDIR}"/chrony-4.7-systemd-gentoo.patch
)

QA_CONFIG_IMPL_DECL_SKIP=(
	# FP, checks with macro afterwards (bug #907877)
	recvmmsg
)

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup.
	rust_pkg_setup
}

src_unpack() {
	cargo_src_unpack
	git-r3_src_unpack
}

src_prepare() {
	default

	sed -i \
		-e 's:/etc/chrony\.conf:/etc/chrony/chrony.conf:g' \
		doc/* examples/* || die

	cp "${FILESDIR}"/chronyd.conf-r3 "${T}"/chronyd.conf || die
}

src_configure() {
	tc-export CC PKG_CONFIG

	# Update from time to time with output from "date +%s"
	# on a system that is time-synced.
	export SOURCE_DATE_EPOCH=1607976314

	# Not an autotools generated script.  C's chronyd and chronyc are built
	# as net-misc/chrony-4.9 builds them, for "make install"; chrony-rs's
	# replace them, with the same paths compiled in.
	local myconf=(
		--enable-scfilter
		--without-tomcrypt
		--without-nss

		--chronysockdir="${EPREFIX}/run/chrony"
		--docdir="${EPREFIX}/usr/share/doc/${PF}"
		--mandir="${EPREFIX}/usr/share/man"
		--prefix="${EPREFIX}/usr"
		--sysconfdir="${EPREFIX}/etc/chrony"
		--with-hwclockfile="${EPREFIX}/etc/adjtime"
		--with-pidfile="${EPREFIX}/run/chrony/chronyd.pid"

		${EXTRA_ECONF}
	)

	if tc-is-cross-compiler ; then
		die "chrony-rs is not set up for cross-compiling"
	fi

	# Print the ./configure call
	edo ./configure "${myconf[@]}"

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

src_compile() {
	emake all docs $(usev !html 'ADOC=true')

	pushd "${RS}" >/dev/null || die
	cargo_src_compile -p chrony --bin chronyd --bin chronyc
	popd >/dev/null || die
}

src_install() {
	default

	# chrony-rs's programs over C's.
	[[ -e ${ED}/usr/sbin/chronyd ]] || die "no C chronyd to replace"
	[[ -e ${ED}/usr/bin/chronyc ]] || die "no C chronyc to replace"
	rm "${ED}"/usr/sbin/chronyd "${ED}"/usr/bin/chronyc || die
	exeinto /usr/sbin
	doexe "${RS}/$(cargo_target_dir)/chronyd"
	exeinto /usr/bin
	doexe "${RS}/$(cargo_target_dir)/chronyc"

	# Compatibility with other distributions who install to /etc/chrony.conf (bug #835461)
	dosym -r /etc/chrony/chrony.conf /etc/chrony.conf

	newinitd "${FILESDIR}"/chronyd.init-r2 chronyd
	newconfd "${T}"/chronyd.conf chronyd

	insinto /etc/chrony
	newins examples/chrony.conf.example1 chrony.conf

	docinto examples
	dodoc examples/*.example*

	newtmpfiles - chronyd.conf <<<"d /run/chrony 0750 ntp ntp"

	if use html ; then
		docinto html
		dodoc doc/*.html
	fi

	keepdir /var/{lib,log}/chrony

	# Prepare a directory for the chrony.drift file (a la ntpsec)
	# Ensures the environment is sane on new installs
	# bug #711058
	fowners ntp:ntp /var/{lib,log}/chrony
	fperms 770 /var/lib/chrony

	insinto /etc/logrotate.d
	newins "${FILESDIR}"/chrony-2.4-r1.logrotate chrony

	systemd_dounit examples/chronyd.service
	systemd_dounit examples/chrony-wait.service
	systemd_enable_ntpunit 50-chrony chronyd.service

	docinto chrony-rs
	dodoc "${RS}"/{README,QUIRKS,SECURITY}.md
}

pkg_preinst() {
	HAD_CAPS=0
	HAD_SECCOMP=0
	HAD_PRE_NEW_SECCOMP_LEVEL=0

	# See https://dev.gentoo.org/~zmedico/portage/doc/portage.html#package-ebuild-phases-after-2.1.5
	# in "Ebuild Phases" for an explanation of why we need to save the variable beforehand
	if has_version 'net-misc/chrony[caps]' ; then
		HAD_CAPS=1
	fi

	if has_version 'net-misc/chrony[seccomp]' ; then
		HAD_SECCOMP=1
	fi

	if has_version '>=net-misc/chrony-4.1[seccomp]' ; then
		# This version introduced a new filter level: -F 2
		# It's a limited set of seccomp filters designed to be 'bare minimum'
		HAD_PRE_NEW_SECCOMP_LEVEL=1
	fi
}

pkg_postinst() {
	tmpfiles_process chronyd.conf

	if [[ -n "${REPLACING_VERSIONS}" ]] && [[ ${HAD_CAPS} -ne 1 ]] ; then
		# bug #719876
		ewarn "Please adjust permissions on ${EROOT}/var/{lib,log}/chrony to be owned by ntp:ntp"
		ewarn "e.g. chown -R ntp:ntp ${EROOT}/var/{lib,log}/chrony"
		ewarn "This is necessary for chrony to drop privileges"
	fi

	# See bug #783915 for general discussion on enabling seccomp filtering
	# by default.
	if [[ ${HAD_SECCOMP} -eq 0 || ${HAD_PRE_NEW_SECCOMP_LEVEL} -eq 0 ]] ; then
		elog "To enable seccomp in a stricter mode, please modify:"
		elog "- ${EROOT}/etc/conf.d/chronyd for OpenRC"
		elog "- systemctl edit chronyd for systemd"
		elog "to use -F 1 or -F -1 instead of -F 2 (see man chronyd)"
		elog "By default, we now use -F 2 which is a baseline/minimal filter."
	fi

	elog "chronyd and chronyc are now chrony-rs's. Their known differences"
	elog "from C are in ${EROOT}/usr/share/doc/${PF}/chrony-rs/{QUIRKS,SECURITY}.md*."
	elog "To go back, remove any package.mask of net-misc/chrony::gentoo and"
	elog "emerge the C release: emerge -1 =net-misc/chrony-4.9"
	elog "(or emerge -1K --getbinpkg=n =net-misc/chrony-4.9 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed)."
}
