# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The Unix install contract. GNU make reads this file before Makefile, so
# the developer targets come from there and this file adds install,
# uninstall and install-smoke.
#
# PREFIX defaults to /usr/local; DESTDIR stages the tree somewhere else
# without changing where it belongs, as deb, rpm, AUR and Homebrew build.
# For a home-directory install:
#   make install PREFIX=$$HOME/.local
# BIN names the binary to install; it is built in release mode when it is
# the default and missing. The manual page and completion scripts come
# from the binary itself (tunnelward man, tunnelward completions), or
# from GEN, a binary this machine can run, when BIN is for another
# architecture (a package for aarch64 staged on x86_64).

include Makefile

PREFIX ?= /usr/local
DESTDIR ?=
BIN ?= target/release/tunnelward
GEN ?= $(BIN)
BINDIR = $(DESTDIR)$(PREFIX)/bin
MANDIR = $(DESTDIR)$(PREFIX)/share/man/man1
DOCDIR = $(DESTDIR)$(PREFIX)/share/doc/tunnelward
BASHDIR = $(DESTDIR)$(PREFIX)/share/bash-completion/completions
ZSHDIR = $(DESTDIR)$(PREFIX)/share/zsh/site-functions
FISHDIR = $(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d
DOCS = README.md CHANGELOG.md SECURITY.md SUPPORT.md LICENSE-GPL LICENSE-MIT LICENSE-APACHE

.PHONY: install uninstall install-smoke

target/release/tunnelward:
	cargo build --locked --release -p tunnelward

install: $(BIN)
	install -d $(BINDIR) $(MANDIR) $(DOCDIR) $(BASHDIR) $(ZSHDIR) $(FISHDIR)
	install -m 0755 $(BIN) $(BINDIR)/tunnelward
	$(GEN) man > $(MANDIR)/tunnelward.1
	$(GEN) completions bash > $(BASHDIR)/tunnelward
	$(GEN) completions zsh > $(ZSHDIR)/_tunnelward
	$(GEN) completions fish > $(FISHDIR)/tunnelward.fish
	chmod 0644 $(MANDIR)/tunnelward.1 $(BASHDIR)/tunnelward $(ZSHDIR)/_tunnelward $(FISHDIR)/tunnelward.fish
	install -m 0644 $(DOCS) $(DOCDIR)/

uninstall:
	rm -f $(BINDIR)/tunnelward $(MANDIR)/tunnelward.1
	rm -f $(BASHDIR)/tunnelward $(ZSHDIR)/_tunnelward $(FISHDIR)/tunnelward.fish
	rm -rf $(DOCDIR)

install-smoke: ## Stage an install and check the tree (scripts/install-smoke.sh)
	bash scripts/install-smoke.sh
