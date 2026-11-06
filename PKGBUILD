pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner"
arch=('x86_64')
license=('BSD-3-Clause')
depends=('pam')
makedepends=('zig>=0.17.0')
install=elev.install
backup=('etc/pam.d/elev')
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'pattern.zig' 'build.zig' 'build.zig.zon' 'elev_c.h' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.install' 'elev.pam' 'LICENSE')
b2sums=('3bdfd5e143b16b319c40efbbe74609b1d7052ce0bf5d0482caca0e5885119938bee10c47ed483859c4b5eee5d9596ff8ce90d93520b4ba3ea08f3851f8c6f083'
        '3ff13dfdf796e34df08d74949f866b544294f47c6fb7b22adf678ab3280872b295df54076725e1958572e566c3b4b9c84fefb6bf0ceff87e844084d5f547fa0a'
        '1d7a31c1dc50764fb2b19ebcacf1d5ad9a60ad8c025c404f69b43a86551a2ece140edfb0e33c29927bb74b0a97595c24605b63188b1b935b1d3f97dd969ba318'
        '69b0200baa1947132f7c824bd33e91cceaebb2b8cfea791ba2c2ca827b0a2c70552c946d73a3a9838f1e449fbb32f7f3fc078ec4f7430f4c8c2484e964387858'
        '2569492e012d1a8353b12502057bea7edc9696c2d01986213c53c8df6c37d829f76e60447227968dd6ddae265943df6cedabfbc1c2fb3e8024549e50cabf33e6'
        '7f87aa760a7f7bf7627193bfbe1abdd081367117867e138bc0b9b00a3293f75d03ecd73cb604047f9a4af02d046d6dc18c1f89ed8fd71a0808a7a40813e0c5e9'
        '904a1d55418bd8c086ff369c163fdeb62a66296959570ba75e8de38e4ecda27c1534757aeb77f71ab054c3f6f148972120af308896b8f77ba708f49c4fab3fc1'
        'bc2411cd8895a6cdf1ecf11eb5ee694849574e3b4bd6ad57a0ab206eb3dac942e4cb94462955ef6ed06267bd54ab254b876239b22e74bc958974ffccf42c7994'
        'a37a5ee27137c4842859b388fffe90bf8a9ed23c8e00e9f4146cbae7d27bf45ae2a5fdbb52adf68291263d0001e2fabf27cd98d173dbe3b1023c68f61cde2481'
        '722f91118218aab8b2ea090132ebb94c3d9f8b79da8f6c68420471d79b6f27d854674ae3a91b5118f3fe27996f56f9c738b919321fa3a062e8d9823c4a3aac5d'
        '1bb959c8273be01f966d7912ccad91062f0e8c69e9e86522cd7bd083807ffb8b2b2af4b8473e59993f534a0fd9a8c779149071f0d7e89242257f99410fd96f6a'
        '5806f5b6b47e7e8686314ab20429f1718aada02c1aa261440e24b66f2deaeaf2e023ba9c289e288a4787a0c94362adc3a826057a797e3933c6b0a2944e64a4c9'
        '75440193a6ffb323d957e7ae5e849e1817eee30a6e41cf41105f54d0942e41a1629d366f43ee43e5ec78b36fde4ca77efa19cee01f212a34ae88ecc076a2bf07'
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
