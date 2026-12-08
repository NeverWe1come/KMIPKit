package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;

/** What sending a request is, for a client, a pool and a batch alike. */
final class Sending {
    private Sending() {}

    /** A call of the library that fills an error: its status. */
    interface Checked {
        int call(Marshal marshal, MemorySegment error);
    }

    /** A call of the library that gives text: its status. */
    interface Texted {
        int call(Marshal marshal, MemorySegment text, MemorySegment error);
    }

    /** Sends {@code request} on the client {@code client} and reads the response. */
    static <R extends Response> R send(MemorySegment client, Request<R> request, Call call) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment structure = request.write(marshal);
            MemorySegment response = marshal.allocate(request.responseLayout());
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_send_with(
                client, request.operation(), structure, Call.write(marshal, call), response, error);
            try {
                KmipException.check(status, error);
                return request.read(response);
            } finally {
                // Accepts a structure the call did not fill.
                Native.kmip_response_free(response);
            }
        }
    }

    static void validate(Checked check) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(check.call(marshal, error), error);
        }
    }

    static String preview(Texted preview) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment text = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(preview.call(marshal, text, error), error);
            return Read.ownedText(text.get(ADDRESS, 0));
        }
    }
}
