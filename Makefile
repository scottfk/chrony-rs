# Makefile - convenience targets for chrony-rs
#
# 20261206 - Created by Claude (claude.ai, Anthropic) - scottfk

REFERENCE ?= ../chrony
CLKNETSIM ?= ../clknetsim

.PHONY: all reference check clippy fmt clean

all:
	cargo build --release

reference:
	tools/build-reference.sh $(REFERENCE)
	tools/build-clknetsim.sh $(CLKNETSIM)

check:
	@test -x $(REFERENCE)/chronyd || tools/build-reference.sh $(REFERENCE)
	@test -x $(CLKNETSIM)/clknetsim || tools/build-clknetsim.sh $(CLKNETSIM)
	CHRONY_REFERENCE=$(abspath $(REFERENCE)) CLKNETSIM_PATH=$(abspath $(CLKNETSIM)) cargo test --release

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

clean:
	cargo clean
