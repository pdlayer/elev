# Fish completions for elev

complete -c elev -s l -l list -d 'List applicable policy rules'
complete -c elev -s h -l help -d 'Show help and exit'
complete -c elev -s v -l version -d 'Show version information and exit'
complete -c elev -s u -l user -r -a '(__fish_complete_users)' -d 'Run the command as the specified user'
complete -c elev -s n -l non-interactive -d 'Never prompt; fail if a password is needed'
complete -c elev -s k -l reset-timestamp -d 'Drop the current TTY authentication cache'
complete -c elev -s K -l reset-all-timestamps -d 'Drop all authentication caches for this user'
complete -c elev -s s -l shell -d "Run the target user's shell"
complete -c elev -s i -l login -d "Run the target user's shell as a login shell"
complete -c elev -s C -l check -f -a '(__fish_complete_path)' -d 'Check a policy file and exit'

# Complete the command name before its arguments; retain Fish file completion.
complete -c elev -n '__fish_use_subcommand' -a '(__fish_complete_command)' -d 'Command to execute'
