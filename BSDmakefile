PREFIX?= /usr/local
BINDIR?= ${PREFIX}/bin
DATADIR?= ${PREFIX}/share
MANDIR?= ${DATADIR}/man
PAMDIR?= /etc/pam.d
# Empty: chosen from the PAM layout under ${DESTDIR}${PAMDIR}.
PAM_PROFILE?=
BASHCOMPDIR?= ${DATADIR}/bash-completion/completions
ZSHCOMPDIR?= ${DATADIR}/zsh/site-functions
FISHCOMPDIR?= ${DATADIR}/fish/vendor_completions.d
RUNTIME_DIR?= /var/run/elev
DESTDIR?=

ZIG?= zig
OPTIMIZE?= ReleaseSafe
AUTH?=
ZIG_FLAGS?=
.if !empty(AUTH)
ZIG_FLAGS+= -Dauth=${AUTH}
.endif

INSTALL?= install
INSTALL_PROGRAM?= ${INSTALL} -m 4755
INSTALL_DATA?= ${INSTALL} -m 0644
MKDIR?= mkdir -p
RM?= rm -f
RM_TREE?= rm -rf

TARGET= elev
ZIG_OUT= zig-out/bin/${TARGET}

.PHONY: all build clean install uninstall test

all: build

build:
	${ZIG} build -Doptimize=${OPTIMIZE} ${ZIG_FLAGS}

test:
	${ZIG} build test -Doptimize=${OPTIMIZE} ${ZIG_FLAGS}

clean:
	${RM_TREE} zig-out .zig-cache zig-pkg src pkg srcpkg
	${RM} ${TARGET} *.pkg.tar.*

install: build
	${MKDIR} ${DESTDIR}${BINDIR}
	${INSTALL_PROGRAM} ${ZIG_OUT} ${DESTDIR}${BINDIR}/${TARGET}
	${MKDIR} ${DESTDIR}${MANDIR}/man1 ${DESTDIR}${MANDIR}/man5 ${DESTDIR}${MANDIR}/man7
	${INSTALL_DATA} elev.1 ${DESTDIR}${MANDIR}/man1/elev.1
	${INSTALL_DATA} elev.5 ${DESTDIR}${MANDIR}/man5/elev.5
	${INSTALL_DATA} elev.7 ${DESTDIR}${MANDIR}/man7/elev.7
	${MKDIR} ${DESTDIR}${BASHCOMPDIR}
	${INSTALL_DATA} elev.bash ${DESTDIR}${BASHCOMPDIR}/elev
	${MKDIR} ${DESTDIR}${ZSHCOMPDIR}
	${INSTALL_DATA} elev.zsh ${DESTDIR}${ZSHCOMPDIR}/_elev
	${MKDIR} ${DESTDIR}${FISHCOMPDIR}
	${INSTALL_DATA} elev.fish ${DESTDIR}${FISHCOMPDIR}/elev.fish
	@os=$$(uname -s); \
	if [ "${AUTH}" != "bsdauth" ] && [ "${AUTH}" != "shadow" ] && { [ "$$os" != "OpenBSD" ] || [ "${AUTH}" = "pam" ]; }; then \
		${MKDIR} ${DESTDIR}${PAMDIR}; \
		if [ -f ${DESTDIR}${PAMDIR}/elev ]; then \
			echo "keeping existing ${DESTDIR}${PAMDIR}/elev"; \
		else \
			profile='${PAM_PROFILE}'; \
			if [ -z "$$profile" ]; then \
				if [ -f ${DESTDIR}${PAMDIR}/system ] && [ ! -f ${DESTDIR}${PAMDIR}/system-auth ]; then \
					profile=elev.pam.bsd; \
				else \
					profile=elev.pam; \
				fi; \
			fi; \
			echo "${INSTALL_DATA} $$profile ${DESTDIR}${PAMDIR}/elev"; \
			${INSTALL_DATA} "$$profile" ${DESTDIR}${PAMDIR}/elev; \
		fi; \
	fi
	${INSTALL} -d -m 700 ${DESTDIR}${RUNTIME_DIR}

uninstall:
	${RM} ${DESTDIR}${BINDIR}/${TARGET}
	${RM} ${DESTDIR}${MANDIR}/man1/elev.1
	${RM} ${DESTDIR}${MANDIR}/man5/elev.5
	${RM} ${DESTDIR}${MANDIR}/man7/elev.7
	${RM} ${DESTDIR}${BASHCOMPDIR}/elev
	${RM} ${DESTDIR}${ZSHCOMPDIR}/_elev
	${RM} ${DESTDIR}${FISHCOMPDIR}/elev.fish
	@f=${DESTDIR}${PAMDIR}/elev; \
	if [ -f "$$f" ]; then \
		for p in elev.pam elev.pam.debian elev.pam.bsd; do \
			if cmp -s "$$p" "$$f"; then \
				echo "${RM} $$f"; ${RM} "$$f"; exit 0; \
			fi; \
		done; \
		echo "keeping modified $$f"; \
	fi
