#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    int listener = -1, client = -1, peer = -1;
    int status = 1;
    const char *operation = "create loopback listener";
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    socklen_t address_size = sizeof(address);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener < 0 ||
        bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        listen(listener, 1) < 0 ||
        getsockname(listener, (struct sockaddr *)&address, &address_size) < 0)
        goto cleanup;

    operation = "create TCP client";
    client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client < 0)
        goto cleanup;

    int enabled = 1;
    operation = "set TCP_NODELAY";
    if (setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) < 0)
        goto cleanup;
    operation = "set SO_KEEPALIVE";
    if (setsockopt(client, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) < 0)
        goto cleanup;

    operation = "connect loopback client";
    if (connect(client, (struct sockaddr *)&address, address_size) < 0)
        goto cleanup;
    operation = "accept loopback connection";
    peer = accept(listener, NULL, NULL);
    if (peer < 0)
        goto cleanup;

    char received;
    operation = "send TCP data";
    if (send(client, "K", 1, MSG_NOSIGNAL) < 0)
        goto cleanup;
    operation = "receive TCP data";
    ssize_t length = recv(peer, &received, sizeof(received), 0);
    if (length < 0)
        goto cleanup;

    operation = NULL;
    if (length == 1 && received == 'K') {
        puts("Plain TCP transfer passed with TCP_NODELAY and SO_KEEPALIVE");
        status = 0;
    } else {
        fputs("Unexpected TCP payload\n", stderr);
    }

cleanup:
    if (operation)
        perror(operation);
    if (peer >= 0)
        close(peer);
    if (client >= 0)
        close(client);
    if (listener >= 0)
        close(listener);
    return status;
}
