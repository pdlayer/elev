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
b2sums=('f95ba2afeeb0d5a12709c593eb05a2c0032ba9e21352c045ae54a4dd8e75ee7e371a3c596a1ba2269d1ab10dedb9aaf3e6748765eae09e1a6a59caad45a4baac'
        '1d7d6ebd6f2b913abd4837dbefa19e30259d49ab892cfe25e18bf3c0361eed4602081bc6871b67b92b1a7cbb0f7d7cd961215c817925302b9a912ae3268b556d'
        'd5e32b481cf8581a03daceae2a9545d99b7a6836e281f3acad3675681b466852947bfcdf4ce173f4541af0fa88c1e365e91da87d9ae7273dedf2284423418dd3'
        '9d6098a9e197950e0e0c6af5ddc9f6de1948c60ea120d61df336d4ed405b1c723ef93c38b570c781f1d646f9912e37941ad3d417c8aa228069ee08471bc1e7f7'
        '9f1740c00e35f0b78760a7017f68e8c8dc4535ae05df81ee349d9439d0c251b0a87a7e4837b6134021035d2b4459c110955bcb30b7627ba39fc6bb5dc8dd0fc0'
        '2b1aa49890f8a16c9864555a9eba2b9793ed3abc6487e191c98ad72e6bbdc7e03ac420adb45f5fe9e0a23f0dd09d1fc230341ee1ed2dd878341df208ad242bd6'
        'c7ac72d59872a8497b2b82b240787012c27d70ec4cbdf1188f575a590d18a6424591558287f0c036a105e965b44f0c4c1a511bc65de03b269c2a17ba2fec7577'
        'cf15851919cc0d909113733b20323833f6e1124d7fdcb0ce806dc1df2e659a6bdd92a0061141809e895fca857c075f285989aafe131a4a64686e7cc883d0b345'
        '623674c9845834b5859756dc57993664d42a5aa94201e7c8c88f127cd95bd73f351940c752b5c63032237f3dd5606c42af81a8ab239c1c5c8cea98320e55ca84'
        '31c2a6aaaadb4b3f43961ef1cea2a4972a98ddd269c6971adf5dfead92a84f6b87d27b7177a9856effecb8b86c8efac619220cf334b4b7f9a2c1c42bf95ab598'
        '906e7e2041a4e5f5a04d5944df546c95f7e1f589d7b4f14bcd0b58e0e2274341604f41f0e239ec20fd8da1f5bdd4c204073bb9423e3d42b28981746d2a22b356'
        '4f7edaabc780fb7b12d951a556719ac52017b1ebf6b56f6c7ad34b376a4994ac3bed012dc9ddc6b21a1687aec76688f86fb89c2c5d1820a4a291599fc00b9618'
        '347b33111a92465bb5b04af407fac27873dbf342a7c05aacff54786c940ef05c13c625b50fc73019878692ce5dc3af9c35e19864b043d13be05db0688813e033'
        'c928f3a4eeb959ce22b6aa6dba236a2972bb83ef367b3f3a064ef6cdb8cb170eb08db445f67c8480cde6970ef8551925d204e5cea2cacae2e2256038940f6d04'
        '0c028b324c091e22b278d5a07df8ed118d10559a66f15849f88d6587865f2ac4711e1456f95c56c1123c21e88ddeea7047bcdfe86879a85c3c8265e3be1e6120'
        'e675f5b359aea94e3b418ed8fd9f21bf18db2474c70eefaf52d830dce7dcf07c15efa61ed44ba0efceb0e4ef92c71225a437933cd849bd056b5c08ab1baa6300'
        'c7c097453b1ce951a6892dfb907a603df347766be656413f68f01b56b00e48337caeb813a52ed55c6cdd8acd33a0f6ebaa4266dd6ac1d35b0572c99381cda7b8'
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
