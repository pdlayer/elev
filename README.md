# elev

elev runs a command as another user, usually root. An administrator writes a short policy saying who may run what and as whom, and elev checks the password through PAM, OpenBSD BSD Auth (`auth_userokay`), or `/etc/shadow` when a rule asks for it.

```
$ elev id
$ elev -u www-data ls /var/www
$ elev -i
```

## What you get

- A policy of one rule per line in `/etc/elev/conf`. The last matching rule wins.
- Rules can be narrowed to an exact command and to each of its arguments (literal values, globs, or a restricted regex).
- `persist` remembers a successful password for a while on the same terminal; `nopass` skips it.
- The command starts with a clean environment and a fixed `PATH`. A bare command name is looked up in the system path, not in the caller's.
- Every start, refusal and failed login is written to syslog (`authpriv`) with the user, target, terminal, full command line and the rule that decided it.
- `elev --check` validates a policy before you rely on it and can tell you whether a specific command would be allowed.

elev is not a sandbox. Once a rule allows a program, that program has the full power of the target user.

## Install

You need Zig 0.17.1 or newer, make, and (for the default PAM backend on Linux/FreeBSD/macOS) PAM headers. On OpenBSD `bsdauth` (`auth_userokay`) is selected automatically; on Linux systems without PAM, build with `AUTH=shadow`.

```
git clone https://github.com/pdlayer/elev
cd elev
make            # or: make AUTH=shadow
sudo make install
```

This installs `elev` setuid root into `/usr/local/bin`, the man pages, completions for bash, zsh and fish, and (when using PAM) a PAM profile at `/etc/pam.d/elev` (an existing one is left alone). Use `PREFIX=...` to install somewhere else and `sudo make uninstall` to remove it; uninstall leaves `/etc/pam.d/elev` in place if you have edited it. BSD make picks up `BSDmakefile` automatically.

Static Linux binaries built with the `shadow` backend (`x86_64-linux-musl` and `aarch64-linux-musl`, no PAM dependency) are also published on GitHub Releases.

The PAM profile includes `system-auth` (Arch, Fedora and similar). On systems that only have `common-auth` (Debian, Ubuntu) `make install` installs `elev.pam.debian` instead, and BSD make installs `elev.pam.bsd` (`include system`). The layout is detected under `$(DESTDIR)$(PAMDIR)`, so a staged install into an empty `DESTDIR` gets `elev.pam`; set `PAM_PROFILE=elev.pam.debian` (or `elev.pam.bsd`) to choose explicitly. For any other layout, adjust `/etc/pam.d/elev`.

### Arch Linux

```
git clone https://github.com/pdlayer/elev
cd elev
makepkg -si
```

### Nix

```
nix build github:pdlayer/elev
```

On NixOS, add the flake as an input and import its module, which creates the setuid wrapper:

```nix
{
  inputs.elev.url = "github:pdlayer/elev";

  outputs = { nixpkgs, elev, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [ elev.nixosModules.default ./configuration.nix ];
    };
  };
}
```

The module installs the setuid wrapper and declares the `elev` PAM service. The policy is up to you, in `configuration.nix`:

```nix
environment.etc."elev/conf" = {
  mode = "0644";
  text = ''
    permit persist :wheel as root
  '';
};
```

Setting `mode` matters: without it NixOS makes `/etc/elev/conf` a symlink into the store, and elev refuses symlinks on the policy path.

## Configure

elev allows nothing until there is a policy. Create `/etc/elev/conf`:

```
# wheel can run anything as root, password remembered for 15 minutes
permit persist=15m :wheel as root

# ops can restart app services and nothing else
permit :ops as root cmd /usr/bin/systemctl restart app-*.service

# alice can update package lists without a password
permit nopass alice as root cmd /usr/bin/apt update
```

The file and every directory above it must be owned by root and not writable by group or others, otherwise elev refuses to use it. With mode `0644` users can see the rules that apply to them with `elev -l`; with `0600` they can't.

Check the policy as root after every edit. A single bad line makes elev reject the whole file.

```
# elev --check
```

To try a draft before installing it, or to ask whether a command would be allowed:

```
$ elev --check=./conf.new
$ elev --check /usr/bin/systemctl restart nginx
```

## Usage

```
elev [-n] [-u user] command [args...]
elev [-n] [-u user] -s | -i
elev -l [-u user]
elev -C[file] [-u user] [command [args...]]
```

| Option | |
|---|---|
| `-u user` | run as `user` instead of root |
| `-s` | start the target user's shell |
| `-i` | start a login shell in the target user's home |
| `-n` | never prompt; fail if a password is needed |
| `-l` | list the rules that apply to you |
| `-C`, `--check` | check the policy without running anything |
| `-k` / `-K` | forget the cached password for this terminal / for all terminals |

## Documentation

- `man 1 elev` for the command
- `man 5 elev` for the policy syntax, with more examples
- `man 7 elev` for how to write a policy that does what you mean and what elev does not protect against

## License

BSD 3-Clause. See [LICENSE](LICENSE).
