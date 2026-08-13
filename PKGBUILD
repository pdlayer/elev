pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner with a compact policy language"
arch=('x86_64')
license=('BSD')
depends=('pam')
makedepends=('zig')
install=elev.install
backup=('etc/pam.d/elev')
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'build.zig' 'build.zig.zon' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.install' 'elev.pam')
sha256sums=('8259a4d73fab8634520625e6a0072d79eb4be88684d2ea9a5494277c85155c05'
            '924eea60bafd13cda482cdebb3fc0c6245fd6864b7426b07db369d27cb4fe756'
            'ebbbb354726b4f3b6c5798f9459a99e0dea287beb10ac861fd72c4a45afab9d8'
            'ce4f36d15804d7131b526988fc1e5396f5f8db7fd9daad5749d90b271f36eef1'
            '77e3a9e4013061cffda5ff4f773b98addfd98766b80d038487be973915be16e1'
            '8593242fc0fc48385a6d41f59844c2b3a6d17a37a220bced3e1e08c29d39b8d9'
            '4a715097ff08e23b5f57f62e64434e6a93d18adc5649415b3b07fdd14703ba70'
            'd38acd9922c579b1d023499a4f84ba737f30a6b49e980ed76ebeae484a39e18b'
            '8a4eee37009813f4a49415a1571a93d75abe977eff5ee3cb6bb02da3a35ab2c8'
            '16fdde09efe0ff8bd8ca98fee1c9f4414688c562aaf5842eab83d6507fdae844'
            '50068a908928598b5bfe49826fa919a4ce439bffca5075478daa426c80f778cb'
            'd9ef10a4d29b86ffe8b69515762f677a4f8db16da8402ca0bbaef7dd74446987'
            'a6969e3f718fce21230f529a206577c235eb57942984cf6d6fe0f9c37917a869'
            'bbdf870e6dacbe79e153ae17bd9ddd0422fcdad44d11dda152c0438649c1b3f2'
            '9313d61876e39a89dbf097d88a17bf20ac1e8c86e4f6909310428bf7919fad16'
            '14079c857dcbcd68cd71bb0cb445c61d7e124c9d09c643078844b0784d028f47'
            'cc9d48880437ed0d309dfaa95d4ddb0c0a19abe8b3960d4f94ddce9bdd18c523'
            '4b04af1b58bc85358700ca5034749a3963bd799b7adb3ac5c90e395e0fb09a93')
# Note: build()/package() cd into $srcdir/$pkgname for VCS/local builds; for a
# plain source-array build the sources land directly in $srcdir (the cd falls
# through harmlessly via '|| true').

build() {
	cd "$srcdir/$pkgname" 2>/dev/null || true
	zig build -Doptimize=ReleaseSafe
}

package() {
	cd "$srcdir/$pkgname" 2>/dev/null || true

	make DESTDIR="$pkgdir" PREFIX=/usr PAMDIR=/etc/pam.d RUNTIME_DIR=/run/elev install
}
