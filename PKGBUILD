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
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'pattern.zig' 'build.zig' 'build.zig.zon' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.install' 'elev.pam')
sha256sums=('31c5838a930ab284694f06d7d38fe65bfae1462ac30b070d62390ceba6529d46'
            '20f014751eab7b62b1d9a21bd143e6004fc53eff86290c8a273b604034915f35'
            'b8c16dca6a723e25dd12603be0865c7f785c225edf4e36f44ca92f615b1e4c5d'
            '31607b537d0a9633d48797d0e3ccb63f0709598b13fa75893f47c4ce3effbfff'
            '8c1de5856141171407b235794ca971b1ee4bf9903e97410838c7f8e0245144c2'
            'bb8687142ebac0f97a5240ca568b55a3f22d75134423c4957b70f5d0a9f3d160'
            '8d1f5fc0dd31e2ea58f87cd5a1e6b60ee9c726f6e7c8b3da043da958f4dd7b80'
            'df945971d2292a6fefb08abb15bb6edc52e661d992c372f650c0ca52c8cd687e'
            'd38acd9922c579b1d023499a4f84ba737f30a6b49e980ed76ebeae484a39e18b'
            '8fada52f28a9f2c822108ef0a1ed13a1df7dd1c6766bc629a00ba9b9cc1cc38c'
            '8a081458f12180bb55ae482424ccdbd2de4dd3090e4debcae9c452510192d541'
            '0b2d397d961dc3ae4b27abb3a8d4c1480fe33f042c3442e48632b946d02faf34'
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
