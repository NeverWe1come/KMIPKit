/*
 * KMIPKit for C: a client of the Key Management Interoperability Protocol
 * (KMIP 2.0, 2.1 and 3.0), every operation, over TLS or HTTPS, in TTLV, JSON
 * or XML. The guide is docs/c-abi.md; the examples are in
 * crates/kmipkit-ffi/examples.
 *
 * THE SHAPE
 *
 *   One function per operation: kmip_<operation>(client, &request, &response,
 *   &error). The request is a structure the caller fills; the response is a
 *   structure the library fills.
 *
 *       kmip_get_request request = KMIP_GET_REQUEST_INIT;
 *       kmip_get_response response;
 *       request.unique_identifier.text = "a-key";
 *       if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
 *           ... response.object ...
 *           kmip_response_free(&response);
 *       }
 *
 *   A handle only where a structure cannot do: a connection (kmip_client), a
 *   pool of them (kmip_pool), a list of attributes (kmip_attributes), a batch
 *   (kmip_batch) and an item of a message (kmip_item), with which any
 *   structure of KMIP that the header does not spell out is built and read.
 *
 * THE RULES
 *
 *   Structures the caller fills (requests, options) start with their size:
 *   always start from the _INIT macro, which sets it and leaves the rest at
 *   zero. Zero or null means "not given": the library's default, or an
 *   optional field that is absent. For an optional number or boolean, which
 *   has no spare value, the field is a pointer: null if absent.
 *
 *   What the caller gives is only read during the call. Nothing given is
 *   kept, except where a function says it takes ownership (kmip_item_add,
 *   kmip_attributes_add_item) and the functions of a trace, a transport or a
 *   handler, which must stay valid as long as what uses them.
 *
 *   What the library gives belongs to an object the caller frees:
 *     - the fields of a response, to the response: kmip_response_free;
 *     - a kmip_buffer: kmip_buffer_free; a char *: kmip_string_free;
 *     - a const pointer returned by a getter, to the object it was got from.
 *   Every _free accepts null. Secrets are erased when freed.
 *
 *   Text is UTF-8 and ends with a zero byte. Times are in milliseconds
 *   unless the name says otherwise.
 *
 * ERRORS
 *
 *   A function that can fail returns a kmip_status: KMIP_STATUS_OK, or what
 *   kind of failure it was. Its last parameter, which may be null, receives
 *   an object with the details (message, hint, the server's Result Reason),
 *   to free with kmip_error_free. Nothing is written to the other outputs of
 *   a call that fails.
 *
 * THREADS
 *
 *   A client, a batch, a connection and the items and lists of attributes
 *   are for one thread at a time. A pool and a listener can be shared.
 *
 * This file is generated from the Rust source of crates/kmipkit-ffi by
 * `cargo xtask ffi`: it is always what the library exports.
 */

#ifndef KMIPKIT_H
#define KMIPKIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmipkit_constants.h"

#ifdef __cplusplus
extern "C" {
#endif
