/*
 * The options of a run: flags on the command line, or the same names in the
 * environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "verify.h"

/* One option: its flag, the placeholder of its value (empty for a switch)
 * and what it is for. */
struct flag {
    const char *name;
    const char *value;
    const char *help;
};

/* Every option, in the order --help lists them. */
static const struct flag FLAGS[] = {
    {"host", "HOST", "The server. The only option that is required."},
    {"transports", "LIST",
     "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
     "Every check runs once over each. Default: ttlv-tls."},
    {"versions", "LIST",
     "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
     "them the server lists in Discover Versions."},
    {"tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."},
    {"https-port", "PORT", "The port of KMIP over HTTPS. Default: 9998."},
    {"https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."},
    {"ca", "FILE", "The CA certificates the server is verified with (PEM)."},
    {"cert", "FILE", "The client certificate (PEM), with --key."},
    {"key", "FILE", "The client private key (PEM), with --cert."},
    {"pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."},
    {"pkcs12-password", "TEXT", "The password of the PKCS#12 archive."},
    {"server-name", "NAME", "The name the server certificate is checked against."},
    {"cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."},
    {"insecure", "", "Do not verify the server certificate."},
    {"timeout", "SECONDS",
     "How long to wait for the server in each read and write. Default: 30."},
    {"username", "TEXT", "A Username and Password credential for every request."},
    {"password", "TEXT", "Its password. Better in the environment than as a flag."},
    {"vendor", "NAME",
     "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
     "written by name in the flexible way, and the checks of its extensions run."},
    {"claims", "FILE",
     "What the server's documentation says it supports, to compare with what is measured "
     "(see verifications/claims for the format)."},
    {"name", "NAME",
     "The name of the report file. Default: the server's name and version from Query."},
    {"output", "DIR", "Where the report is written. Default: the current directory."},
    {"only", "TEXT", "Run only the rows whose name contains this. No report is written."},
    {"verbose", "", "Print the checks that pass too."},
    {"help", "", "Print this."},
};

#define FLAG_COUNT (sizeof FLAGS / sizeof FLAGS[0])

/* The value each flag was given on the command line, or NULL. */
static char *given[FLAG_COUNT];
/* The values read from the environment, so that option() can return
 * pointers that stay valid. */
static char *from_environment[FLAG_COUNT];

static void forget_options(void)
{
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        free(given[i]);
        free(from_environment[i]);
        given[i] = NULL;
        from_environment[i] = NULL;
    }
}

static int flag_index(const char *name, size_t length)
{
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        if (strlen(FLAGS[i].name) == length && strncmp(FLAGS[i].name, name, length) == 0) {
            return (int)i;
        }
    }
    return -1;
}

char *options_parse(int count, char **arguments)
{
    static bool registered = false;
    if (!registered) {
        atexit(forget_options);
        registered = true;
    }
    for (int i = 1; i < count; i++) {
        const char *argument = arguments[i];
        if (strncmp(argument, "--", 2) != 0) {
            return format_text("%s: options start with --", argument);
        }
        const char *body = argument + 2;
        const char *equals = strchr(body, '=');
        size_t length = equals != NULL ? (size_t)(equals - body) : strlen(body);
        int index = flag_index(body, length);
        if (index < 0) {
            return format_text("--%.*s: no such option", (int)length, body);
        }
        const char *value;
        if (FLAGS[index].value[0] == '\0') {
            value = "yes";
        } else if (equals != NULL) {
            value = equals + 1;
        } else if (i + 1 < count) {
            value = arguments[++i];
        } else {
            return format_text("--%s needs a value", FLAGS[index].name);
        }
        free(given[index]);
        given[index] = copy_text(value);
    }
    return NULL;
}

const char *option(const char *name)
{
    int index = flag_index(name, strlen(name));
    if (index < 0) {
        return NULL;
    }
    const char *value = given[index];
    if (value == NULL) {
        text variable = {0};
        text_add(&variable, "KMIPKIT_INTEROP_");
        for (const char *c = name; *c != '\0'; c++) {
            char upper = *c == '-' ? '_' : (char)toupper((unsigned char)*c);
            text_add_bytes(&variable, &upper, 1);
        }
        const char *found = getenv(variable.data);
        free(variable.data);
        if (found != NULL) {
            /* Copied: what getenv returns may not outlive the next call. */
            free(from_environment[index]);
            from_environment[index] = copy_text(found);
            value = from_environment[index];
        }
    }
    return value != NULL && value[0] != '\0' ? value : NULL;
}

bool option_list(const char *name, strings *items)
{
    const char *value = option(name);
    items->items = NULL;
    items->count = 0;
    if (value == NULL) {
        return false;
    }
    const char *start = value;
    for (;;) {
        const char *end = strchr(start, ',');
        size_t length = end != NULL ? (size_t)(end - start) : strlen(start);
        while (length > 0 && isspace((unsigned char)start[0])) {
            start++;
            length--;
        }
        while (length > 0 && isspace((unsigned char)start[length - 1])) {
            length--;
        }
        if (length > 0) {
            char *item = allocate(length + 1);
            memcpy(item, start, length);
            strings_add(items, item);
            free(item);
        }
        if (end == NULL) {
            break;
        }
        start = end + 1;
    }
    return true;
}

char *options_usage(void)
{
    text usage = {0};
    text_add(&usage,
             "kmipkit-verify-c: tries everything KMIP defines against a server and writes what it "
             "found as a report.\n\n"
             "Usage: kmipkit-verify-c --host HOST [options]\n\n"
             "Every option can also be given in the environment: --tls-port is "
             "KMIPKIT_INTEROP_TLS_PORT.\n\n");
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        if (FLAGS[i].value[0] == '\0') {
            text_addf(&usage, "  --%s\n      %s\n", FLAGS[i].name, FLAGS[i].help);
        } else {
            text_addf(&usage, "  --%s %s\n      %s\n", FLAGS[i].name, FLAGS[i].value,
                      FLAGS[i].help);
        }
    }
    return usage.data;
}
