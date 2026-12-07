#define _GNU_SOURCE
// Avoid glibc fortify wrappers (incompatible with translate-c); header is only translated.
#define _FORTIFY_SOURCE 0
#if defined(__linux__) && !defined(__GLIBC__) && __has_include(<bits/alltypes.h>) && !defined(__DEFINED_struct_timespec)
// Avoid musl's unnamed bitfields in struct timespec, which make translate-c demote it to opaque.
#define __NEED_time_t
#include <bits/alltypes.h>
struct timespec {
    time_t tv_sec;
#if __SIZEOF_LONG__ == 4 && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    int __pad0;
#endif
    long tv_nsec;
#if __SIZEOF_LONG__ == 4 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    int __pad1;
#endif
};
#define __DEFINED_struct_timespec
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <crypt.h>
#include <shadow.h>
#endif
