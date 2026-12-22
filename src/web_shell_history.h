#ifndef KERNOX_WEB_SHELL_HISTORY_H
#define KERNOX_WEB_SHELL_HISTORY_H

#include <linux/types.h>

/* Disk and dashboard fields for alerts written before this rule was retired. */
#define WEB_SHELL_ID "web-shell"

enum web_parent { WEB_UNKNOWN, WEB_PHP_FPM, WEB_APACHE2, WEB_HTTPD, WEB_NGINX };
enum shell_kind { SHELL_UNKNOWN, SHELL_SH, SHELL_BASH, SHELL_DASH, SHELL_ZSH, SHELL_KSH, SHELL_ASH, SHELL_FISH };

struct web_shell_event {
    __u64 monotonic_ns;
    __u32 pid, tid, uid, ppid;
    __u32 parent, shell;
};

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
