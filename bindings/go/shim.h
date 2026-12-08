/*
 * The C side of the functions the library calls back (a trace, a
 * transport, a handler, the completion of an asynchronous request). Each
 * receives as its `user` a cgo.Handle of the Go value it is for, carried as
 * an integer: no Go pointer is ever given to C. The functions are in
 * shim.c; they call the Go functions of callbacks.go.
 */

#ifndef KMIPKIT_GO_SHIM_H
#define KMIPKIT_GO_SHIM_H

#include <stdint.h>

#include "kmipkit.h"

/* A cgo.Handle as the `user` pointer of a callback. */
void *kmipkit_go_user(uintptr_t handle);

void kmipkit_go_trace(void *user, const kmip_event *event);

void kmipkit_go_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply);
void kmipkit_go_close(void *user);

uint32_t kmipkit_go_on_put(void *user, const kmip_put_request *request, kmip_refusal *refusal);
uint32_t kmipkit_go_on_notify(void *user, const kmip_notify_request *request,
                              kmip_refusal *refusal);
uint32_t kmipkit_go_on_query(void *user, const kmip_query_request *request, uint32_t version,
                             kmip_query_response *response, kmip_refusal *refusal);

#ifndef KMIP_NO_ASYNC
void kmipkit_go_completion(void *user, kmip_status status, const void *response,
                           const kmip_error *error);
void kmipkit_go_batch_completion(void *user, kmip_status status,
                                 const kmip_batch_results *results, const kmip_error *error);
#endif

#endif /* KMIPKIT_GO_SHIM_H */
