#compdef elev

_elev() {
    _arguments -S \
        '(-u --user)'{-u,--user}'[run the command as user]:user:_users' \
        '(-n --non-interactive)'{-n,--non-interactive}'[never prompt; fail if a password is needed]' \
        '(-v --version)'{-v,--version}'[show version]' \
        '(-h --help)'{-h,--help}'[show help]' \
        '(-k --reset-timestamp)'{-k,--reset-timestamp}'[invalidate cached authentication]' \
        '(-K --reset-all-timestamps)'{-K,--reset-all-timestamps}'[invalidate every cached authentication]' \
        '*::arguments: _normal'
}

_elev "$@"
