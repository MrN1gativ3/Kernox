#include <assert.h>
#include "web_shell.h"

int main(void)
{
    assert(classify_web_parent((char[16]){"php-fpm8.5"}) == WEB_PHP_FPM);
    assert(classify_web_parent((char[16]){"php-fpm"}) == WEB_PHP_FPM);
    assert(classify_web_parent((char[16]){"apache2"}) == WEB_APACHE2);
    assert(classify_web_parent((char[16]){"httpd"}) == WEB_HTTPD);
    assert(classify_web_parent((char[16]){"nginx"}) == WEB_NGINX);
    assert(!classify_web_parent((char[16]){"php-fpm8."}));
    assert(!classify_web_parent((char[16]){"php-fpm8.5-lab"}));
    assert(!classify_web_parent((char[16]){"systemd"}));
    assert(classify_shell((char[16]){"sh"}) == SHELL_SH);
    assert(classify_shell((char[16]){"bash"}) == SHELL_BASH);
    assert(classify_shell((char[16]){"dash"}) == SHELL_DASH);
    assert(!classify_shell((char[16]){"systemctl"}));
    assert(!classify_shell((char[16]){"bash-wrapper"}));
    return 0;
}
