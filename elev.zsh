#compdef elev

_elev() {
    _arguments -S \
        '(-l --list)'{-l,--list}'[list applicable policy rules]' \
        '(-u --user)'{-u,--user}'[run the command as user]:user:_users' \
        '(-n --non-interactive)'{-n,--non-interactive}'[never prompt; fail if a password is needed]' \
        '(-v --version)'{-v,--version}'[show version]' \
        '(-h --help)'{-h,--help}'[show help]' \
        '(-k --reset-timestamp)'{-k,--reset-timestamp}'[invalidate cached authentication]' \
        '(-K --reset-all-timestamps)'{-K,--reset-all-timestamps}'[invalidate every cached authentication]' \
        '(-s --shell -i --login)'{-s,--shell}"[run the target user's shell]" \
        '(-i --login -s --shell)'{-i,--login}"[run the target user's shell as a login shell]" \
        '(-C --check)'{-C-,--check=-}'[check a policy file and exit]::file:_files' \
        '*::arguments: _normal'
}

_elev "$@"
