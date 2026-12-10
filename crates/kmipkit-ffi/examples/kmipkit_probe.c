/*
 * The command kmipkit-probe, from C: it measures what a KMIP server needs
 * beyond the standard and writes its profile and a report, leaving nothing
 * of its own on the server.
 *
 *   ./kmipkit_probe --help
 *   ./kmipkit_probe --host kms.example.com --ca ca.pem --cert client.pem \
 *       --key client.key --out results
 *
 * All of it is in the library (kmip_probe_command): the options, the files
 * and the exit code are those of the command of every other language
 * (docs/probe.md). What a program adds is the signals: the first Ctrl-C or
 * SIGTERM stops the measuring, and the library destroys what it had made
 * before it returns; the second ends the program there.
 */

#include "common.h"

#include <signal.h>

static kmip_probe_stop *stop;

static void told_to_stop(int number)
{
    /* Only what a signal handler may do. */
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    (void)number;
    kmip_probe_stop_now(stop);
}

int main(int count, char **arguments)
{
    stop = kmip_probe_stop_new();
    signal(SIGINT, told_to_stop);
    signal(SIGTERM, told_to_stop);
#ifdef SIGPIPE
    /* Nobody reads what it prints (kmipkit_probe | head): it goes on. */
    signal(SIGPIPE, SIG_IGN);
#endif
    const char *const *options = (const char *const *)(arguments + 1);
    int32_t code = EXIT_FAILURE;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_probe_command(options, count > 0 ? (size_t)(count - 1) : 0, stop, &code, &error);
    /* The stop is not freed: a signal may still come. */
    return status == KMIP_STATUS_OK ? code : common_report(status, error);
}
