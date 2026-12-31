#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

/* A normal authenticated TLS request. BIO_get_ktls_send distinguishes fallback. */
int main(int argc, char **argv)
{
    if ((argc != 3 && argc != 4) || (strcmp(argv[1], "ktls") && strcmp(argv[1], "fallback") &&
                      strcmp(argv[1], "userspace"))) {
        fputs("Usage: ktls-vm-client ktls|fallback|userspace TRUSTED_CERT.pem [PORT]\n", stderr);
        return 2;
    }
    char address[32];
    const char *port = argc == 4 ? argv[3] : "4443";
    if (strlen(port) != strspn(port, "0123456789") || !*port || strlen(port) > 5)
        return 2;
    snprintf(address, sizeof(address), "127.0.0.1:%s", port);

    int status = 1;
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    BIO *connection = NULL;
    SSL *tls = NULL;
    if (!context || SSL_CTX_load_verify_locations(context, argv[2], NULL) != 1)
        goto cleanup;
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    if (!strcmp(argv[1], "userspace"))
        SSL_CTX_clear_options(context, SSL_OP_ENABLE_KTLS);
    else
        SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS);

    connection = BIO_new_ssl_connect(context);
    if (!connection || BIO_get_ssl(connection, &tls) != 1 || !tls ||
        X509_VERIFY_PARAM_set1_host(SSL_get0_param(tls), "localhost", 0) != 1 ||
        SSL_set_tlsext_host_name(tls, "localhost") != 1 ||
        BIO_set_conn_hostname(connection, address) != 1 ||
        BIO_do_connect(connection) != 1 || BIO_do_handshake(connection) != 1)
        goto cleanup;

    static const char request[] = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
    if (BIO_write(connection, request, sizeof(request) - 1) != sizeof(request) - 1)
        goto cleanup;
    char response[128] = {};
    for (size_t i = 0; i + 1 < sizeof(response); ++i) {
        if (BIO_read(connection, &response[i], 1) != 1)
            goto cleanup;
        if (response[i] == '\n')
            break;
    }

    int ktls = BIO_get_ktls_send(SSL_get_wbio(tls)) != 0;
    if (strncmp(response, "HTTP/1.0 200 ", sizeof("HTTP/1.0 200 ") - 1)) {
        fputs("Expected HTTP 200 from the local test server\n", stderr);
        goto cleanup;
    }
    printf("HTTP 200, kernel TLS transmit %s\n", ktls ? "active" : "inactive");
    status = (ktls != !strcmp(argv[1], "ktls"));

cleanup:
    if (status)
        ERR_print_errors_fp(stderr);
    BIO_free_all(connection);
    SSL_CTX_free(context);
    return status;
}
