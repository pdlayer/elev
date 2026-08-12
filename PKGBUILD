pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner with a compact policy language"
arch=('x86_64')
license=('BSD')
depends=('pam')
makedepends=('zig')
install=elev.install
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'build.zig' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.install' 'elev.pam')
sha256sums=('SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP' 'SKIP')
# Note: build()/package() cd into $srcdir/$pkgname for VCS/local builds; for a
# plain source-array build the sources land directly in $srcdir (the cd falls
# through harmlessly via '|| true').

build() {
	cd "$srcdir/$pkgname" 2>/dev/null || true
	zig build -Doptimize=ReleaseSafe
}

package() {
	cd "$srcdir/$pkgname" 2>/dev/null || true

	make DESTDIR="$pkgdir" PREFIX=/usr PAMDIR=/etc/pam.d install

	install -dm700 "$pkgdir/etc/elev"
}
