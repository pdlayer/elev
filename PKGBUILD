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
sha256sums=(
            '8149c6c3b09402728d0740b166d351f0d9316c3e0a9caa25b6a5c8ad76642ff9'
            'd1c64747b04372e3238cbc1bab8e115d190d40b4bf63390d403fb44c9933a034'
            'c816ed7fa80787f97000912affe4fe0814b7b7a32714ede4e905b0bdcd9caa44'
            '80557967020f41687fb20a11daea584312fa83aa560a83e067d037f970b5df31'
            '1012a27f0d0203136c4d2f598fce1277fc4355987c761486b19774010e2cb42c'
            '5282c0900ead1cf84b058255eda7f73bb0208ea896d7cacef2a9b807ec2f72a2'
            '4a715097ff08e23b5f57f62e64434e6a93d18adc5649415b3b07fdd14703ba70'
            'd38acd9922c579b1d023499a4f84ba737f30a6b49e980ed76ebeae484a39e18b'
            '8a4eee37009813f4a49415a1571a93d75abe977eff5ee3cb6bb02da3a35ab2c8'
            'fdf466cfc27c2fe2a2b6dd9c49933a980db157937b729cadabf4b83eb2f0ba0b'
            '3246be241f8ec4c6adaf9083fc658bcdaf175b659433e028934e6205bbbe4809'
            'b3dbe78bac3d71cebed975d5986f4b56e9f1e7aa7185b11307a1b9975d3fee7e'
            '545e97aede4effef38303d5daa3fd5be661d97ee700a4ffac7d3bf2d07db0f0a'
            'bbdf870e6dacbe79e153ae17bd9ddd0422fcdad44d11dda152c0438649c1b3f2'
            '9313d61876e39a89dbf097d88a17bf20ac1e8c86e4f6909310428bf7919fad16'
            '14079c857dcbcd68cd71bb0cb445c61d7e124c9d09c643078844b0784d028f47'
            'cc9d48880437ed0d309dfaa95d4ddb0c0a19abe8b3960d4f94ddce9bdd18c523'
            '4b04af1b58bc85358700ca5034749a3963bd799b7adb3ac5c90e395e0fb09a93'
)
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

	install -dm700 "$pkgdir/etc/elev"
}
