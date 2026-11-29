#define _GNU_SOURCE
// translate-c cannot translate glibc's __builtin_object_size() fortify
// wrappers (they pass a C bool where a c_int is expected), and this header is
// only translated, never compiled: no C object code is linked. Keep the level
// at 0 so the generated declarations stay usable.
#define _FORTIFY_SOURCE 0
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
