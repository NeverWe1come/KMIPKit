/*
 * The functions the library calls back, which call the Go functions of
 * callbacks.go with the handle they were given, and the functions that give
 * the library a handle as its `user` pointer (shim.h says why that happens
 * here and not in Go). They only cast: what the library lends lives during
 * the call, and the Go side copies what it keeps.
 */

#include "shim.h"

#include <stdlib.h>

#include "_cgo_export.h"

void kmipkit_go_wipe_free(void *pointer, size_t size)
{
    volatile unsigned char *bytes = pointer;
    for (size_t i = 0; i < size; i++) {
        bytes[i] = 0;
    }
    free(pointer);
}

void kmipkit_go_options_trace(kmip_options *options, uintptr_t handle)
{
    options->trace = kmipkit_go_trace;
    options->trace_user = (void *)handle;
}

kmip_status kmipkit_go_set_trace(kmip_client *client, uintptr_t handle, kmip_error **error)
{
    if (handle == 0) {
        return kmip_client_set_trace(client, NULL, NULL, error);
    }
    return kmip_client_set_trace(client, kmipkit_go_trace, (void *)handle, error);
}

void kmipkit_go_options_request_hook(kmip_options *options, uintptr_t handle)
{
    options->request_hook = kmipkit_go_request_hook;
    options->request_hook_user = (void *)handle;
}

kmip_status kmipkit_go_set_request_hook(kmip_client *client, uintptr_t handle, kmip_error **error)
{
    if (handle == 0) {
        return kmip_client_set_request_hook(client, NULL, NULL, error);
    }
    return kmip_client_set_request_hook(client, kmipkit_go_request_hook, (void *)handle, error);
}

kmip_status kmipkit_go_client_over(uintptr_t handle, uint32_t version, kmip_client **client,
                                   kmip_error **error)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = (void *)handle;
    transport.exchange = kmipkit_go_exchange;
    transport.close = kmipkit_go_close;
    return kmip_client_over(&transport, version, client, error);
}

void kmipkit_go_handler(kmip_handler *handler, uintptr_t handle, int on_put, int on_notify,
                        int on_query, int on_message)
{
    handler->size = sizeof *handler;
    handler->user = (void *)handle;
    handler->on_put = on_put ? kmipkit_go_on_put : NULL;
    handler->on_notify = on_notify ? kmipkit_go_on_notify : NULL;
    handler->on_query = on_query ? kmipkit_go_on_query : NULL;
    handler->on_message = on_message ? kmipkit_go_on_message : NULL;
}

uintptr_t kmipkit_go_thread(void)
{
    static _Thread_local char here;
    return (uintptr_t)&here;
}

/* How many lines this thread is giving to Go: a handler that calls the
 * package back does it on the same thread. */
static _Thread_local int giving_lines;

int kmipkit_go_in_a_line(void)
{
    return giving_lines > 0;
}

void kmipkit_go_log_set(uint32_t level, uintptr_t handle)
{
    kmip_log_set(level, level == KMIP_LOG_OFF ? NULL : kmipkit_go_log, (void *)handle);
}

void kmipkit_go_log(void *context, uint32_t level, const char *target, const char *text)
{
    giving_lines++;
    goLog((uintptr_t)context, level, (char *)target, (char *)text);
    giving_lines--;
}

void kmipkit_go_trace(void *user, const kmip_event *event)
{
    goTrace((uintptr_t)user, (kmip_event *)event);
}

void kmipkit_go_request_hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    /* Go only reads the message: cgo has no const. */
    goRequestHook((uintptr_t)user, (uint8_t *)message, len, verdict);
}

void kmipkit_go_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    goExchange((uintptr_t)user, (uint8_t *)request, len, reply);
}

void kmipkit_go_close(void *user)
{
    goClose((uintptr_t)user);
}

uint32_t kmipkit_go_on_put(void *user, const kmip_put_request *request, kmip_refusal *refusal)
{
    return goOnPut((uintptr_t)user, (kmip_put_request *)request, refusal);
}

uint32_t kmipkit_go_on_notify(void *user, const kmip_notify_request *request,
                              kmip_refusal *refusal)
{
    return goOnNotify((uintptr_t)user, (kmip_notify_request *)request, refusal);
}

uint32_t kmipkit_go_on_query(void *user, const kmip_query_request *request, uint32_t version,
                             kmip_query_response *response, kmip_refusal *refusal)
{
    return goOnQuery((uintptr_t)user, (kmip_query_request *)request, version, response, refusal);
}

void kmipkit_go_on_message(void *user, uint32_t version)
{
    goOnMessage((uintptr_t)user, version);
}

#ifndef KMIP_NO_ASYNC
/* How many functions of Go a pool is calling on this thread. */
static _Thread_local int on_a_pool_thread;

int kmipkit_go_on_a_pool_thread(void)
{
    return on_a_pool_thread;
}

void kmipkit_go_async_trace(void *user, const kmip_event *event)
{
    on_a_pool_thread++;
    goTrace((uintptr_t)user, (kmip_event *)event);
    on_a_pool_thread--;
}

void kmipkit_go_async_request_hook(void *user, const uint8_t *message, size_t len,
                                   kmip_verdict *verdict)
{
    on_a_pool_thread++;
    goRequestHook((uintptr_t)user, (uint8_t *)message, len, verdict);
    on_a_pool_thread--;
}

void kmipkit_go_async_exchange(void *user, const uint8_t *request, size_t len,
                               kmip_async_reply *reply)
{
    goAsyncExchange((uintptr_t)user, (uint8_t *)request, len, reply);
}

void kmipkit_go_async_close(void *user)
{
    on_a_pool_thread++;
    goClose((uintptr_t)user);
    on_a_pool_thread--;
}

void kmipkit_go_async_options(kmip_options *options)
{
    if (options->trace != NULL) {
        options->trace = kmipkit_go_async_trace;
    }
    if (options->request_hook != NULL) {
        options->request_hook = kmipkit_go_async_request_hook;
    }
}

kmip_status kmipkit_go_async_set_trace(const kmip_async_pool *pool, uintptr_t handle,
                                       kmip_error **error)
{
    return kmip_async_pool_set_trace(pool, handle == 0 ? NULL : kmipkit_go_async_trace,
                                     (void *)handle, error);
}

kmip_status kmipkit_go_async_set_request_hook(const kmip_async_pool *pool, uintptr_t handle,
                                              kmip_error **error)
{
    return kmip_async_pool_set_request_hook(
        pool, handle == 0 ? NULL : kmipkit_go_async_request_hook, (void *)handle, error);
}

kmip_status kmipkit_go_async_pool_over(uintptr_t handle, uint32_t version,
                                       kmip_async_pool **pool, kmip_error **error)
{
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = (void *)handle;
    transport.exchange = kmipkit_go_async_exchange;
    transport.close = kmipkit_go_async_close;
    return kmip_async_pool_over(&transport, version, pool, error);
}

kmip_status kmipkit_go_async_send(const kmip_async_pool *pool, uint32_t operation,
                                  const void *request, const kmip_call *call, uintptr_t handle,
                                  kmip_error **error)
{
    return kmip_async_send_with(pool, operation, request, call, kmipkit_go_completion,
                                (void *)handle, error);
}

kmip_status kmipkit_go_async_send_raw(const kmip_async_pool *pool, uint32_t operation,
                                      const void *request, const kmip_call *call,
                                      uintptr_t handle, kmip_error **error)
{
    return kmip_async_send_raw(pool, operation, request, call, kmipkit_go_completion,
                               (void *)handle, error);
}

kmip_status kmipkit_go_async_batch_send(const kmip_async_pool *pool, kmip_batch *batch,
                                        uintptr_t handle, kmip_error **error)
{
    return kmip_async_batch_send(pool, batch, kmipkit_go_batch_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_retire(const kmip_async_pool *pool, const char *unique_identifier,
                                    const kmip_item *reason, uint32_t state, uintptr_t handle,
                                    kmip_error **error)
{
    return kmip_async_retire(pool, unique_identifier, reason, state, kmipkit_go_completion,
                             (void *)handle, error);
}

kmip_status kmipkit_go_async_detect_profile(const kmip_async_pool *pool, uintptr_t handle,
                                            kmip_error **error)
{
    return kmip_async_detect_profile(pool, kmipkit_go_completion, (void *)handle, error);
}

void kmipkit_go_completion(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    goCompletion((uintptr_t)user, status, (void *)response, (kmip_error *)error);
}

void kmipkit_go_batch_completion(void *user, kmip_status status,
                                 const kmip_batch_results *results, const kmip_error *error)
{
    goBatchCompletion((uintptr_t)user, status, (kmip_batch_results *)results,
                      (kmip_error *)error);
}
#endif

#ifndef KMIP_NO_PROBE
void kmipkit_go_probe_progress_of(kmip_probe_options *options, uintptr_t handle)
{
    options->progress = kmipkit_go_probe_progress;
    options->progress_user = (void *)handle;
}

void kmipkit_go_probe_progress(void *user, uint64_t number, const char *what)
{
    goProbeProgress((uintptr_t)user, number, (char *)what);
}
#endif
