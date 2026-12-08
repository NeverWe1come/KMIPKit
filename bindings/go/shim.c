/*
 * The functions the library calls back, which call the Go functions of
 * callbacks.go with the handle they were given. They only cast: what the
 * library lends lives during the call, and the Go side copies what it keeps.
 */

#include "shim.h"

#include "_cgo_export.h"

void *kmipkit_go_user(uintptr_t handle)
{
    return (void *)handle;
}

void kmipkit_go_trace(void *user, const kmip_event *event)
{
    goTrace((uintptr_t)user, (kmip_event *)event);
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

#ifndef KMIP_NO_ASYNC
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

/* What an empty value points to, for Go (shim.h). */
static const uint8_t no_bytes;

static kmip_bytes for_go(kmip_bytes bytes)
{
    if (bytes.data != NULL && bytes.len == 0) {
        bytes.data = &no_bytes;
    }
    return bytes;
}

kmip_bytes kmipkit_go_correlation_value(const kmip_error *error)
{
    return for_go(kmip_error_correlation_value(error));
}

kmip_bytes kmipkit_go_item_text(const kmip_item *item)
{
    return for_go(kmip_item_get_text(item));
}

kmip_bytes kmipkit_go_item_bytes(const kmip_item *item)
{
    return for_go(kmip_item_get_bytes(item));
}
