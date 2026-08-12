PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
MANDIR ?= $(DATADIR)/man
PAMDIR ?= /etc/pam.d
BASHCOMPDIR ?= $(DATADIR)/bash-completion/completions
ZSHCOMPDIR ?= $(DATADIR)/zsh/site-functions
RUNTIME_DIR ?= /var/run/elev
DESTDIR ?=

ZIG ?= zig
OPTIMIZE ?= ReleaseSafe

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
	$(ZIG) build -Doptimize=$(OPTIMIZE)

test:
	$(ZIG) build test -Doptimize=$(OPTIMIZE)

clean:
	$(RM_TREE) zig-out .zig-cache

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
	$(MKDIR) $(DESTDIR)$(PAMDIR)
	$(INSTALL_DATA) elev.pam $(DESTDIR)$(PAMDIR)/elev

uninstall:
	$(RM) $(DESTDIR)$(BINDIR)/$(TARGET)
	$(RM) $(DESTDIR)$(MANDIR)/man1/elev.1
	$(RM) $(DESTDIR)$(MANDIR)/man5/elev.5
	$(RM) $(DESTDIR)$(MANDIR)/man7/elev.7
	$(RM) $(DESTDIR)$(BASHCOMPDIR)/elev
	$(RM) $(DESTDIR)$(ZSHCOMPDIR)/_elev
	$(RM) $(DESTDIR)$(PAMDIR)/elev
