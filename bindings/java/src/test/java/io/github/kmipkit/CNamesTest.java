package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.ResultStatus;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

/** The texts of the library name what Java has, not what C has. */
class CNamesTest {
    @Test
    void theTableIsGeneratedFromTheHeader() {
        assertEquals("Client.locate", CNames.of("kmip_locate"));
        assertEquals("Client.version()", CNames.of("kmip_client_version"));
        assertEquals("AsyncPool.create", CNames.of("kmip_async_create"));
        assertEquals("ClientOptions", CNames.of("kmip_options"));
        assertEquals("ClientOptions.timeout", CNames.of("kmip_options.timeout_ms"));
        assertEquals("UnreadableAttributes.KEEP", CNames.of("KMIP_UNREADABLE_ATTRIBUTES_KEEP"));
        assertEquals("QueryFunction.QUERY_OPERATIONS", CNames.of("KMIP_QUERY_FUNCTION_QUERY_OPERATIONS"));
        assertEquals(null, CNames.of("kmip_string_free"));
    }

    @Test
    void textsAreTranslated() {
        assertEquals("`Client.locate` finds objects by name; see `Client.version()`.",
            CNames.translate("`kmip_locate` finds objects by name; see `kmip_client_version`."));
        assertEquals("`ClientOptions.unreadableAttributes = UnreadableAttributes.KEEP`",
            CNames.translate("`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`"));
        assertEquals("`ClientOptions.certificateFile` and `ClientOptions.keyFile`",
            CNames.translate("`certificate_file` and `key_file` of `kmip_options`"));
        // What has no Java name, and prose, stay as they are.
        assertEquals("`kmip_string_free` frees it, as unique_identifier says",
            CNames.translate("`kmip_string_free` frees it, as unique_identifier says"));
    }

    @Test
    void theHintOfARequestNotInTheVersionNamesJava() {
        Client client = Client.over(request -> {
            throw new IllegalStateException("nothing is sent");
        }, KmipVersion.V2_1);
        try (client) {
            KmipException notIn = assertThrows(KmipException.class,
                () -> client.validateRequest(new GetRequest().uniqueIdentifier(Id.name("a-name"))));
            assertTrue(notIn.isNotInVersion());
            assertNotNull(notIn.hint());
            assertTrue(notIn.hint().contains("Client.version()"), notIn.hint());
            assertFalse(notIn.hint().contains("kmip_"), notIn.hint());
        }
    }

    @Test
    void theHintOfATraceEventNamesJava() {
        // A request for an object the server does not have: the trace tells
        // of the failure, with the hint that names Client.locate.
        List<Event> events = new CopyOnWriteArrayList<>();
        try (Client client = Client.connect(TestServer.get().options().trace(events::add))) {
            assertThrows(KmipException.class,
                () -> client.get(new GetRequest().uniqueIdentifier("there is no such object")));
        }
        Event failed = events.stream().filter(e -> e.kind() == EventKind.FAILED).findFirst().orElseThrow();
        assertNotNull(failed.hint(), failed.toString());
        assertTrue(failed.hint().contains("Client.locate"), failed.hint());
        for (String text : new String[] {failed.hint(), failed.text(), failed.error()}) {
            assertFalse(text.contains("kmip_"), text);
            assertFalse(text.contains("ClientBuilder"), text);
        }
    }

    @Test
    void theHintOfAnObjectNotFoundNamesJava() {
        // A server that has no object: what the library hints names Client.locate.
        try (Client client = Client.connect(TestServer.get().options())) {
            KmipException missing = assertThrows(KmipException.class,
                () -> client.get(new GetRequest().uniqueIdentifier("there is no such object")));
            assertEquals(ResultStatus.OPERATION_FAILED, missing.resultStatus());
            assertTrue(missing.resultReason() == ResultReason.ITEM_NOT_FOUND
                || missing.resultReason() == ResultReason.OBJECT_NOT_FOUND);
            assertNotNull(missing.hint());
            assertTrue(missing.hint().contains("Client.locate"), missing.hint());
            assertFalse(missing.hint().contains("kmip_"), missing.hint());
        }
    }
}
