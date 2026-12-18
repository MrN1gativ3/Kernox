#ifndef KERNOX_DAEMON_H
#define KERNOX_DAEMON_H

#include <stdio.h>

/* Return -1 for commands handled by the standalone CLI. */
int daemon_command(int argc, char **argv);
void daemon_usage(FILE *out);

#endif
