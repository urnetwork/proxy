/*
 * Preloaded into openvpn by main.go. It writes what the TLS exporter gives
 * OpenVPN, and the exporter master secret it comes from, to
 * $OVPN_CAPTURE_SECRETS. For generated test keys only.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef void (*keylog_callback)(const SSL *ssl, const char *line);

static void write_line(const char *name, const char *value)
{
    const char *path = getenv("OVPN_CAPTURE_SECRETS");
    FILE *f = path ? fopen(path, "a") : NULL;
    if (f) {
        fprintf(f, "%s %s\n", name, value);
        fclose(f);
    }
}

static void on_keylog(const SSL *ssl, const char *line)
{
    (void)ssl;
    if (strncmp(line, "EXPORTER_SECRET ", 16) == 0) {
        write_line("EXPORTER_SECRET", strrchr(line, ' ') + 1);
    }
}

static SSL_CTX *with_keylog(SSL_CTX *ctx)
{
    void (*set)(SSL_CTX *, keylog_callback) = dlsym(RTLD_NEXT, "SSL_CTX_set_keylog_callback");
    if (ctx && set) {
        set(ctx, on_keylog);
    }
    return ctx;
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *method)
{
    SSL_CTX *(*real)(const SSL_METHOD *) = dlsym(RTLD_NEXT, "SSL_CTX_new");
    return with_keylog(real(method));
}

SSL_CTX *SSL_CTX_new_ex(OSSL_LIB_CTX *lib, const char *propq, const SSL_METHOD *method)
{
    SSL_CTX *(*real)(OSSL_LIB_CTX *, const char *, const SSL_METHOD *) = dlsym(RTLD_NEXT, "SSL_CTX_new_ex");
    return with_keylog(real(lib, propq, method));
}

int SSL_export_keying_material(SSL *ssl, unsigned char *out, size_t olen,
                               const char *label, size_t llen,
                               const unsigned char *context, size_t contextlen,
                               int use_context)
{
    int (*real)(SSL *, unsigned char *, size_t, const char *, size_t,
                const unsigned char *, size_t, int) = dlsym(RTLD_NEXT, "SSL_export_keying_material");
    int ok = real(ssl, out, olen, label, llen, context, contextlen, use_context);
    if (ok == 1) {
        char *hex = calloc(llen + 1 + 2 * olen + 1, 1);
        if (hex) {
            memcpy(hex, label, llen);
            hex[llen] = ' ';
            for (size_t i = 0; i < olen; i++) {
                sprintf(hex + llen + 1 + 2 * i, "%02x", out[i]);
            }
            write_line("EKM", hex);
            free(hex);
        }
    }
    return ok;
}
