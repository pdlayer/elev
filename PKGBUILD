pkgname=elev
pkgver=1.0.0
pkgrel=1
pkgdesc="Small PAM-backed setuid command runner"
arch=('x86_64')
license=('BSD-3-Clause')
depends=('pam')
makedepends=('zig')
install=elev.install
backup=('etc/pam.d/elev')
source=('main.zig' 'common.zig' 'config.zig' 'pam.zig' 'execution.zig' 'util.zig' 'pattern.zig' 'build.zig' 'build.zig.zon' 'elev.1' 'elev.5' 'elev.7' 'Makefile' 'BSDmakefile' 'elev.bash' 'elev.zsh' 'elev.fish' 'elev.install' 'elev.pam' 'LICENSE')
b2sums=('b5e823078d8b61d5872a91e49b5eb785bf41f3285834a84f3af71b8a00a9b209d897d080fcc8e7a825f1c62e48bffcbfd3f545b0b72af9810024029c93c59bd2'
        '00ff6a722c11b3c56778b4f214ef1086efda61c82021f87764cd8b4747a8cc22b071b030fa448ccb6cf6e7740b9fc2c863bc0ad06d6da144c638c22f53b287c2'
        '6247f8eb5be7c019a3c6536f985cfc02b30ea6137e0345992ef03688c1b3f3064e24f409adfdbecfc7426137e721acf33f2397e84100a361df954dd2ab0d790c'
        '6a2ed6a96ce001c6280cb6a30b787f32f9758686fc38e05511adf839114d0b674389c8f828336c246801bbe636d97a3b78ee89a3e0d6c048049e963dd8756af6'
        '4d35e07c56bc9e196c6390aae4ca6b36e49f58c8317851c75a7a5604aac1a6586d96ea79f063acf16a8a76d92bf1ff1e56a7743194709f17c461aa5e39fe5a93'
        '2b1aa49890f8a16c9864555a9eba2b9793ed3abc6487e191c98ad72e6bbdc7e03ac420adb45f5fe9e0a23f0dd09d1fc230341ee1ed2dd878341df208ad242bd6'
        'e5bf8e0338e141bcb877b3b1d19eb3b13821e5d588511bb9f12a62cf33314cc90d6f0038b5b0e3dff7f31186d535c721a4fb3dbb4592aad89b03519440a1a94a'
        'cf15851919cc0d909113733b20323833f6e1124d7fdcb0ce806dc1df2e659a6bdd92a0061141809e895fca857c075f285989aafe131a4a64686e7cc883d0b345'
        '623674c9845834b5859756dc57993664d42a5aa94201e7c8c88f127cd95bd73f351940c752b5c63032237f3dd5606c42af81a8ab239c1c5c8cea98320e55ca84'
        '5dd4600ffb62b2ead3904e2d2fae485445b48f09f33fedc58a84e9c22a679afbaa734361cbe67c1eab2216aaefe4bd3f58620333367ba9236f8a2e8a1ef76ce1'
        '07c214cea0bbb2ff43950ce18e06e69a6f8618527fd50987706c66136c692e931190736655fa155376fce400f6f0c504a36aa63e37e49991c075d2160150df58'
        'c150212bdfe3af699313918742a25c98e403d5065e738c3e59cd6af4ce8213a5b4432b63fa8a637fd13cea14245c36468750fac5865e627f72658a17959448c0'
        '347b33111a92465bb5b04af407fac27873dbf342a7c05aacff54786c940ef05c13c625b50fc73019878692ce5dc3af9c35e19864b043d13be05db0688813e033'
        'c928f3a4eeb959ce22b6aa6dba236a2972bb83ef367b3f3a064ef6cdb8cb170eb08db445f67c8480cde6970ef8551925d204e5cea2cacae2e2256038940f6d04'
        '049dba1be9c8b3e0bab4ff7a703a32f922876c44dbb830bff78bfc2b875f1609efa1b64819e28a78c53ff75679eea56ea36085abbef31c7bca57b4703cfffd9f'
        'bbb96c4fec22951f319db43e6b263cc087bac46f5968216438e31d24131a9a7a0bca334a6830e8e3cca0edff49a643f17ca9ab30285780e257ce265565b50cb6'
        '3d0f2cc877244d46d3b8f591a19695dfb46fd4d7992afaad268c72d56a611a90cb4e7efb97250f540134226502c605fbc9ad380ed1b116fe137ca98a572805f1'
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
