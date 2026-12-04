#define _GNU_SOURCE
// translate-c cannot translate glibc's __builtin_object_size() fortify
// wrappers (they pass a C bool where a c_int is expected), and this header is
// only translated, never compiled: no C object code is linked. Keep the level
// at 0 so the generated declarations stay usable.
#define _FORTIFY_SOURCE 0
#if defined(__linux__) && !defined(__GLIBC__) && __has_include(<bits/alltypes.h>) && !defined(__DEFINED_struct_timespec)
// musl's struct timespec uses unnamed bitfields for 32-bit endianness padding,
// which causes translate-c to demote struct timespec (and struct stat) to opaque.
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
