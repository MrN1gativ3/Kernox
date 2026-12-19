#ifndef KERNOX_WEB_SHELL_H
#define KERNOX_WEB_SHELL_H

#include <linux/types.h>

#define WEB_SHELL_ID "web-shell"
#define WEB_TASK_COMM 16

enum web_parent { WEB_UNKNOWN, WEB_PHP_FPM, WEB_APACHE2, WEB_HTTPD, WEB_NGINX };
enum shell_kind { SHELL_UNKNOWN, SHELL_SH, SHELL_BASH, SHELL_DASH, SHELL_ZSH, SHELL_KSH, SHELL_ASH, SHELL_FISH };

struct web_shell_event {
    __u64 monotonic_ns;
    __u32 pid, tid, uid, ppid;
    __u32 parent, shell;
};

static inline enum shell_kind classify_shell(const char name[WEB_TASK_COMM])
{
    if (!__builtin_memcmp(name, "sh", 3)) return SHELL_SH;
    if (!__builtin_memcmp(name, "bash", 5)) return SHELL_BASH;
    if (!__builtin_memcmp(name, "dash", 5)) return SHELL_DASH;
    if (!__builtin_memcmp(name, "zsh", 4)) return SHELL_ZSH;
    if (!__builtin_memcmp(name, "ksh", 4)) return SHELL_KSH;
    if (!__builtin_memcmp(name, "ash", 4)) return SHELL_ASH;
    if (!__builtin_memcmp(name, "fish", 5)) return SHELL_FISH;
    return SHELL_UNKNOWN;
}

static inline enum web_parent classify_web_parent(const char name[WEB_TASK_COMM])
{
    if (!__builtin_memcmp(name, "apache2", 8)) return WEB_APACHE2;
    if (!__builtin_memcmp(name, "httpd", 6)) return WEB_HTTPD;
    if (!__builtin_memcmp(name, "nginx", 6)) return WEB_NGINX;
    if (__builtin_memcmp(name, "php-fpm", 7))
        return WEB_UNKNOWN;
    if (!name[7])
        return WEB_PHP_FPM;

    /* Match packaged PHP-FPM names such as php-fpm8.5. */
    int digit = 0, dot = 0;
    for (int i = 7; i < WEB_TASK_COMM; ++i) {
        if (!name[i])
            return digit ? WEB_PHP_FPM : WEB_UNKNOWN;
        if (name[i] == '.' && digit && !dot) {
            digit = 0;
            dot = 1;
        } else if (name[i] >= '0' && name[i] <= '9') {
            digit = 1;
        } else {
            return WEB_UNKNOWN;
        }
    }
    return WEB_UNKNOWN;
}

static inline const char *web_parent_name(__u32 parent)
{
    switch (parent) {
    case WEB_PHP_FPM: return "php-fpm";
    case WEB_APACHE2: return "apache2";
    case WEB_HTTPD: return "httpd";
    case WEB_NGINX: return "nginx";
    default: return 0;
    }
}

static inline const char *web_shell_name(__u32 shell)
{
    switch (shell) {
    case SHELL_SH: return "sh";
    case SHELL_BASH: return "bash";
    case SHELL_DASH: return "dash";
    case SHELL_ZSH: return "zsh";
    case SHELL_KSH: return "ksh";
    case SHELL_ASH: return "ash";
    case SHELL_FISH: return "fish";
    default: return 0;
    }
}

#endif
