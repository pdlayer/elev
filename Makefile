PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
MANDIR ?= $(DATADIR)/man
PAMDIR ?= /etc/pam.d
# Empty: chosen from the PAM layout under $(DESTDIR)$(PAMDIR).
PAM_PROFILE ?=
BASHCOMPDIR ?= $(DATADIR)/bash-completion/completions
ZSHCOMPDIR ?= $(DATADIR)/zsh/site-functions
FISHCOMPDIR ?= $(DATADIR)/fish/vendor_completions.d
RUNTIME_DIR ?= /var/run/elev
DESTDIR ?=

ZIG ?= zig
OPTIMIZE ?= ReleaseSafe
ZIG_FLAGS ?=
ZIG_ENV ?=

# Systems without GCC's crtbeginS.o (e.g. Chimera Linux with LLVM compiler-rt)
# fail Zig's native libc detection; fall back to Zig's bundled musl libc.
ifeq ($(filter clean uninstall,$(MAKECMDGOALS)),)
ifeq ($(shell uname -s),Linux)
ifneq ($(shell $(ZIG) libc >/dev/null 2>&1 && echo ok),ok)
ZIG_ENV := PKG_CONFIG_ALLOW_SYSTEM_CFLAGS=1 PKG_CONFIG_ALLOW_SYSTEM_LIBS=1
ZIG_FLAGS += -Dtarget=$(shell uname -m)-linux-musl --search-prefix /usr
endif
endif
endif

INSTALL ?= install
INSTALL_PROGRAM ?= $(INSTALL) -m 4755
INSTALL_DATA ?= $(INSTALL) -m 0644
MKDIR ?= mkdir -p
RM ?= rm -f
RM_TREE ?= rm -rf

TARGET := elev
ZIG_OUT := zig-out/bin/$(TARGET)

.PHONY: all build clean install uninstall test

all: build

build:
	$(ZIG_ENV) $(ZIG) build -Doptimize=$(OPTIMIZE) $(ZIG_FLAGS)

test:
	$(ZIG_ENV) $(ZIG) build test -Doptimize=$(OPTIMIZE) $(ZIG_FLAGS)

clean:
	$(RM_TREE) zig-out .zig-cache zig-pkg src pkg srcpkg
	$(RM) $(TARGET) *.pkg.tar.*

install: build
	$(MKDIR) $(DESTDIR)$(BINDIR)
	$(INSTALL_PROGRAM) $(ZIG_OUT) $(DESTDIR)$(BINDIR)/$(TARGET)
	$(MKDIR) $(DESTDIR)$(MANDIR)/man1 $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man7
	$(INSTALL_DATA) elev.1 $(DESTDIR)$(MANDIR)/man1/elev.1
	$(INSTALL_DATA) elev.5 $(DESTDIR)$(MANDIR)/man5/elev.5
	$(INSTALL_DATA) elev.7 $(DESTDIR)$(MANDIR)/man7/elev.7
	$(MKDIR) $(DESTDIR)$(BASHCOMPDIR)
	$(INSTALL_DATA) elev.bash $(DESTDIR)$(BASHCOMPDIR)/elev
	$(MKDIR) $(DESTDIR)$(ZSHCOMPDIR)
	$(INSTALL_DATA) elev.zsh $(DESTDIR)$(ZSHCOMPDIR)/_elev
	$(MKDIR) $(DESTDIR)$(FISHCOMPDIR)
	$(INSTALL_DATA) elev.fish $(DESTDIR)$(FISHCOMPDIR)/elev.fish
	$(MKDIR) $(DESTDIR)$(PAMDIR)
	@# An existing profile belongs to the administrator and is kept.
	@# Debian-style systems have common-auth instead of system-auth.
	@if [ -f $(DESTDIR)$(PAMDIR)/elev ]; then \
		echo "keeping existing $(DESTDIR)$(PAMDIR)/elev"; \
	else \
		profile='$(PAM_PROFILE)'; \
		if [ -z "$$profile" ]; then \
			if [ -f $(DESTDIR)$(PAMDIR)/common-auth ] && [ ! -f $(DESTDIR)$(PAMDIR)/system-auth ]; then \
				profile=elev.pam.debian; \
			else \
				profile=elev.pam; \
			fi; \
		fi; \
		echo "$(INSTALL_DATA) $$profile $(DESTDIR)$(PAMDIR)/elev"; \
		$(INSTALL_DATA) "$$profile" $(DESTDIR)$(PAMDIR)/elev; \
	fi
	$(INSTALL) -d -m 700 $(DESTDIR)$(RUNTIME_DIR)

uninstall:
	$(RM) $(DESTDIR)$(BINDIR)/$(TARGET)
	$(RM) $(DESTDIR)$(MANDIR)/man1/elev.1
	$(RM) $(DESTDIR)$(MANDIR)/man5/elev.5
	$(RM) $(DESTDIR)$(MANDIR)/man7/elev.7
	$(RM) $(DESTDIR)$(BASHCOMPDIR)/elev
	$(RM) $(DESTDIR)$(ZSHCOMPDIR)/_elev
	$(RM) $(DESTDIR)$(FISHCOMPDIR)/elev.fish
	@# The PAM profile goes only if it is still one of the shipped ones.
	@f=$(DESTDIR)$(PAMDIR)/elev; \
	if [ -f "$$f" ]; then \
		for p in elev.pam elev.pam.debian elev.pam.bsd; do \
			if cmp -s "$$p" "$$f"; then \
				echo "$(RM) $$f"; $(RM) "$$f"; exit 0; \
			fi; \
		done; \
		echo "keeping modified $$f"; \
	fi
