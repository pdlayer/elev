pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner"
arch=('x86_64')
license=('BSD-3-Clause')
depends=('pam')
makedepends=('zig>=0.17.1')
install=elev.install
backup=('etc/pam.d/elev')
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'pattern.zig' 'build.zig' 'build.zig.zon' 'elev_c.h' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.install' 'elev.pam' 'LICENSE')
b2sums=('3ca4e557415da44e13eff7e411dca4c76d176d81e8fe7aa76e26dcc422319afaad06ab2921031b0ceaac134b8a2449505959f43ce3cd95635f03e227f2cab206'
        '590a148d97fd3343af67c2135724cff38fa17ba5940f80e627c3a31994a7bef6302a8360e4d1b9d40b0fe3cb035e0dcc62d44c2ef3b59da1b9a993c8c08353c6'
        '421fea0fccea4e7e2af91e7d595483867555365fd2c0cbd46ec7113c6135c89ffe15773b46628d9bfcb2c466fd2a0034e1b41ccff2e86fef6521926425ff576b'
        '5320e81c5529ed1ae9cc503c574604bafe6ee146ae846f03d8348273d35bc169b2b631448240808840657aa3194f30303aa6f1f3ffb4b458b369e4f5e15613d0'
        '8de2af41f53ab32c01f9db0182b271fc89035b21b2d86c3e59d5f6030d32ef78e0cd50ee9e1cc426facc418f5d397d90394edb03aa21d3308a3bf7cd090c6464'
        '7f87aa760a7f7bf7627193bfbe1abdd081367117867e138bc0b9b00a3293f75d03ecd73cb604047f9a4af02d046d6dc18c1f89ed8fd71a0808a7a40813e0c5e9'
        '904a1d55418bd8c086ff369c163fdeb62a66296959570ba75e8de38e4ecda27c1534757aeb77f71ab054c3f6f148972120af308896b8f77ba708f49c4fab3fc1'
        'bc2411cd8895a6cdf1ecf11eb5ee694849574e3b4bd6ad57a0ab206eb3dac942e4cb94462955ef6ed06267bd54ab254b876239b22e74bc958974ffccf42c7994'
        '299d803ae6a4b331e69eda640efc4c368d048a1efaf06ec834610dad43b660391e26e3f5d485669bd6043b7cdb212fb7b9daacc94891b50f55d06bddb1927078'
        '722f91118218aab8b2ea090132ebb94c3d9f8b79da8f6c68420471d79b6f27d854674ae3a91b5118f3fe27996f56f9c738b919321fa3a062e8d9823c4a3aac5d'
        'c74048ae4b13d6039cdde85c89545094c9283dac2d8b6a00aa824c442666bcee32c98f8ab79609866dde30b4a95fa8138b938f000f455a8686aaa2b63d8942a0'
        'fd29d482719a6d354fd7462a3c9db2f183163bb4df925c25d7c5a6b1767eee761e2170343c1af2cc37f437e66bfa6d888ab618836b891a70f0d31cd75669fa81'
        '69ce327ccd6d07bed553251a5575e8f07cb0e270698bae0d70856241ba01ff26fb8252b055560f00ef3406fa5103e7e05c85364d655a6b2e9d100df6917140cd'
        '347b33111a92465bb5b04af407fac27873dbf342a7c05aacff54786c940ef05c13c625b50fc73019878692ce5dc3af9c35e19864b043d13be05db0688813e033'
        'c928f3a4eeb959ce22b6aa6dba236a2972bb83ef367b3f3a064ef6cdb8cb170eb08db445f67c8480cde6970ef8551925d204e5cea2cacae2e2256038940f6d04'
        '65008966b4f8e0752b5d3d0f8adeb98abb413097dacbf5e47b101203a592c6095857945f4a907bd8f423507ddb31b7f880cd134cbdf2b9d7f2fa94f1ae4f3c4d'
        '5c04bf40ac7760be49d87c9c494f6641871f9a987fa292da00a585afbdfa825847d694ba937bc6d1d1fabf3e7a2ab37f4f5d6d84007967a9d9c0bed220372ee6'
        'a5702b06cd4f7942e8a4265499a5b3887de231d0659f7c6404faf5f29e64c4130deff62f700b9133a364452052cb214af0b5edada592f653bfc961e99f13460f'
        '63cf6b87897c02117c8fdcf3a81e11b84512dc3c7d95e459b243a8588f0ff455ca3792be80991eeefdf170051047c18909a5fcac80e9b393f023dfdcbe50e84b'
        '50e6cd855a40b714d4a44950d2a95d8ddece99c740343fb28c58aeae7eb1e63837c82e69c783af2b95bea945bf4e41dc2b23ba2e4a5db9b8340eec2be9dbcf67'
        'd44616a87c306b5a3efd1bb5279f9d4a3fc303eff08720a3e46bbfb13723bb763f754f06b7acf68bb35f320f7d789100b7ba06539a983a1f923f3e88d00167d5')

build() {
	cd "$srcdir/$pkgname" 2>/dev/null || true
	zig build -Doptimize=ReleaseSafe
}

package() {
	cd "$srcdir/$pkgname" 2>/dev/null || true

	install -Dm4755 zig-out/bin/elev "$pkgdir/usr/bin/elev"

	install -Dm644 elev.1 "$pkgdir/usr/share/man/man1/elev.1"
	install -Dm644 elev.5 "$pkgdir/usr/share/man/man5/elev.5"
	install -Dm644 elev.7 "$pkgdir/usr/share/man/man7/elev.7"

	install -Dm644 elev.bash "$pkgdir/usr/share/bash-completion/completions/elev"
	install -Dm644 elev.zsh "$pkgdir/usr/share/zsh/site-functions/_elev"
	install -Dm644 elev.fish "$pkgdir/usr/share/fish/vendor_completions.d/elev.fish"

	install -Dm644 elev.pam "$pkgdir/etc/pam.d/elev"
	install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"

	# /run/elev is not shipped: it lives on a tmpfs, and elev creates it with mode
	# 0700 root on first use.
}
