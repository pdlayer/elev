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
b2sums=('a4fa3db3af89806b458c238144cd77f1106975787bb4c6c447a2b703044ecf203280bde11209f8ef1bea361a02184d5c65eb92fca0f3446afac71101b1c20bb4'
        '936d03a14fcdb6992dec529fc84e3e163141a9bdbeabb7254fb7901bad1e481a45bf956a33a7ea957d4ef00a4f0a9a8c22d2c38b010c8de4dce13c48c041ab19'
        '472d890595d8797bb33173ea617778d63317dc3195b633894024f3affa79a7a4d84bc134913b11198cb7700edb6968378286127c81366704ba7574db68433cbc'
        '64818d0533e83c519868db4f29e34b680348e738d9c318d633270658a25ce3b82aa21103199124edbca15333dc274dfcd71c52664d70fb0b5b984ac0e4afdc42'
        '1b4ba574b57abf4b3910dc7cac641d422e4381e664d60e73c27be58e0470accd0e18adb34994a37e0a6118e2cb0abe9f8dd11b4cbb4ac220f65e8c93d300a166'
        '7f87aa760a7f7bf7627193bfbe1abdd081367117867e138bc0b9b00a3293f75d03ecd73cb604047f9a4af02d046d6dc18c1f89ed8fd71a0808a7a40813e0c5e9'
        '590763bb25bd973c9adf83d9f1381ac78e82fba03a52bdd446f2e3e445d34afdbb2fec143945f1b93ab7f6599ff1305ac14792e2760daab23731f0601f484912'
        'bc2411cd8895a6cdf1ecf11eb5ee694849574e3b4bd6ad57a0ab206eb3dac942e4cb94462955ef6ed06267bd54ab254b876239b22e74bc958974ffccf42c7994'
        '299d803ae6a4b331e69eda640efc4c368d048a1efaf06ec834610dad43b660391e26e3f5d485669bd6043b7cdb212fb7b9daacc94891b50f55d06bddb1927078'
        '21f74c5062a00091a9d4dc44c5544c396a03355261fdb10b49330363d7cf62d09301dbca0ed0ce642335027726fc24a023d6c07aa594e609d2402125a8be00f7'
        'e05b1eabb31e30b17ea73f42b755bc18386d1274e6b6a37ec1e6419cb287b0d87eea005d735be4ae1b917944c15d390d643549304400c8d88f57ee3ea5e70d7d'
        '6cf917ec02499c06b82bfa0046effc43a423cb0d7796e2d5d872ba21182fa8e7d76e3cc1b641ec90416e14ae8846c1633e8762821e9e832ac41a0204dc13c1d6'
        '69ce327ccd6d07bed553251a5575e8f07cb0e270698bae0d70856241ba01ff26fb8252b055560f00ef3406fa5103e7e05c85364d655a6b2e9d100df6917140cd'
        '347b33111a92465bb5b04af407fac27873dbf342a7c05aacff54786c940ef05c13c625b50fc73019878692ce5dc3af9c35e19864b043d13be05db0688813e033'
        'c928f3a4eeb959ce22b6aa6dba236a2972bb83ef367b3f3a064ef6cdb8cb170eb08db445f67c8480cde6970ef8551925d204e5cea2cacae2e2256038940f6d04'
        '65008966b4f8e0752b5d3d0f8adeb98abb413097dacbf5e47b101203a592c6095857945f4a907bd8f423507ddb31b7f880cd134cbdf2b9d7f2fa94f1ae4f3c4d'
        '5c04bf40ac7760be49d87c9c494f6641871f9a987fa292da00a585afbdfa825847d694ba937bc6d1d1fabf3e7a2ab37f4f5d6d84007967a9d9c0bed220372ee6'
        'a5702b06cd4f7942e8a4265499a5b3887de231d0659f7c6404faf5f29e64c4130deff62f700b9133a364452052cb214af0b5edada592f653bfc961e99f13460f'
        '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce'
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
