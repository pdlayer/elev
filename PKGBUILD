pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner"
arch=('x86_64')
license=('BSD-3-Clause')
depends=('pam')
makedepends=('zig>=0.17.1')
backup=('etc/pam.d/elev')
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'pattern.zig' 'build.zig' 'build.zig.zon' 'elev_c.h' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.pam' 'LICENSE')
b2sums=('667dbabd61e9a1d311d1098cef7e74caceb0b5b4760bcafa4b0b7e570a14e9dabf47a543b4016f5e0e3a22ed3aca48ca86ccda288d1b6128d120c1583e6e909d'
        '26ab5efb32a4e41c0640db17a2a45f94e76ca45c9d5df7e9c8609efb1648f417b9b7c28ca334f7627fb6fb36bea42a4d35be73f3930c2e0e7a13bbdde7486671'
        'b01c22854e13eb7e4e76458753e93af914ee8afce741b37aca7f685b6b28f692a789b9979848878cd27dcd6001df2260dc4fd8fcda5fc029ebde41a5378d8853'
        '9db459e2a7e2599032252d7922b585b81fd0df441613ae9b33454f7281ca1c6ade8cddb7df49154064b4f8347b526fd27c0c1a83b52d25861f163965a5857942'
        'ad9569a05afc154068a12537a61ae00465c8630000c905fef39d29b0e6aae4a8ac7cb1d93a78efe6459b328d395d823497ab3a4cdae3b7fbb284226b68afd239'
        '7f87aa760a7f7bf7627193bfbe1abdd081367117867e138bc0b9b00a3293f75d03ecd73cb604047f9a4af02d046d6dc18c1f89ed8fd71a0808a7a40813e0c5e9'
        '590763bb25bd973c9adf83d9f1381ac78e82fba03a52bdd446f2e3e445d34afdbb2fec143945f1b93ab7f6599ff1305ac14792e2760daab23731f0601f484912'
        'bc2411cd8895a6cdf1ecf11eb5ee694849574e3b4bd6ad57a0ab206eb3dac942e4cb94462955ef6ed06267bd54ab254b876239b22e74bc958974ffccf42c7994'
        '299d803ae6a4b331e69eda640efc4c368d048a1efaf06ec834610dad43b660391e26e3f5d485669bd6043b7cdb212fb7b9daacc94891b50f55d06bddb1927078'
        '21f74c5062a00091a9d4dc44c5544c396a03355261fdb10b49330363d7cf62d09301dbca0ed0ce642335027726fc24a023d6c07aa594e609d2402125a8be00f7'
        '6e583d3578d7bf8cc80a427adab947cb69bcded5c6c34b0cacff2a48da8c159ee6b3fff98809c1986a71c9b89108d6ebbfff6aa214a78bd8e6aa3cb2a5c5c07d'
        '015a2fee9b6d7f7a6df486c819ca877a6141827944f579c322521f2f29e2bb75a6484764f227a4ac64f6c3c1696ed728c3aaa40867295667617ee7908a343bf7'
        '1e1cd74b757987b7380f30502bd5e074121fce851bf55a5cd821da13e0215f501c316ae15380b3de49272cda0429f5e8f2a8a6e10c240843a7e99553e3ffe954'
        'ddb9a4193371266c824510f00557ccfa20ccbbae4f67b320d9f69f6a19d6abfa0bf5ca1a1f281dd63c72c259ab3c5ced325eb4e087821f7cfb6ab38ee95b8917'
        '83465a9cbf036986ff2f57de63f95be6496423f618e7868f01848cd58bc7f38d6acba5b47aa93dd9d4506e82f2fcc519b07d79705380425ed832c60bfe09a546'
        '65008966b4f8e0752b5d3d0f8adeb98abb413097dacbf5e47b101203a592c6095857945f4a907bd8f423507ddb31b7f880cd134cbdf2b9d7f2fa94f1ae4f3c4d'
        '5c04bf40ac7760be49d87c9c494f6641871f9a987fa292da00a585afbdfa825847d694ba937bc6d1d1fabf3e7a2ab37f4f5d6d84007967a9d9c0bed220372ee6'
        'a5702b06cd4f7942e8a4265499a5b3887de231d0659f7c6404faf5f29e64c4130deff62f700b9133a364452052cb214af0b5edada592f653bfc961e99f13460f'
        '50e6cd855a40b714d4a44950d2a95d8ddece99c740343fb28c58aeae7eb1e63837c82e69c783af2b95bea945bf4e41dc2b23ba2e4a5db9b8340eec2be9dbcf67'
        'd44616a87c306b5a3efd1bb5279f9d4a3fc303eff08720a3e46bbfb13723bb763f754f06b7acf68bb35f320f7d789100b7ba06539a983a1f923f3e88d00167d5')

build() {
	zig build -Doptimize=ReleaseSafe
}

package() {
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
