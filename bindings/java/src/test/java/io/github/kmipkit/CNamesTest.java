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
        // A setting of the options alone is its setter, and a field of the
        // responses named alone is their accessor.
        assertEquals("`ClientOptions.unreadableAttributes(UnreadableAttributes.KEEP)`: in the response's "
                + "`unreadAttributes()`",
            CNames.translate("`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`: "
                + "in the response's `unread_attributes`"));
        assertEquals("`LocateRequest.maximumItems` and `LocateRequest.offsetItems`",
            CNames.translate("`maximum_items` and `offset_items`"));
        assertEquals("`ClientOptions.certificateFile` and `ClientOptions.keyFile`",
            CNames.translate("`certificate_file` and `key_file` of `kmip_options`"));
        // A setting of the connection or of a call, and a server profile.
        assertEquals("`ClientOptions.maskNames(MaskNames.NUMBER)` or `Call.maskNames(MaskNames.NUMBER)` writes "
                + "their numbers instead. `ClientOptions.profile(Profile.find(product, version))` sets everything "
                + "it needs: `Profile.find(\"Cosmian KMS\", \"5.30.0\")`.",
            CNames.translate("`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call` writes "
                + "their numbers instead. `profile_product` and `profile_version` of `kmip_options` sets "
                + "everything it needs: `\"Cosmian KMS\"` and `\"5.30.0\"`."));
        // The hint of an answer that is not KMIP in JSON or XML: the profile,
        // the options and the raw send.
        assertEquals("`ClientOptions.profile(Profile.find(product, version))` reads its names: "
                + "`Profile.find(\"Cosmian KMS\", \"5.30.0\")`. Another KMIP version (`ClientOptions.versions`), "
                + "not this encoding (`ClientOptions.encoding`). `Client.sendRaw` on a connection in TTLV "
                + "gives the payload unread.",
            CNames.translate("`profile_product` and `profile_version` of `kmip_options` reads its names: "
                + "`\"Cosmian KMS\"` and `\"5.30.0\"`. Another KMIP version (`kmip_options.versions`), "
                + "not this encoding (`kmip_options.encoding`). `kmip_send_raw` on a connection in TTLV "
                + "gives the payload unread."));
        assertEquals("Profile.find", CNames.of("kmip_profile_check"));
        assertEquals("Call.maskNames", CNames.of("kmip_call.mask_names"));
        assertEquals("ListenerOptions.naming", CNames.of("kmip_listener_options.naming"));
        // What has no Java name, and prose, stay as they are.
        assertEquals("`kmip_string_free` frees it, as unique_identifier says",
            CNames.translate("`kmip_string_free` frees it, as unique_identifier says"));
    }

    @Test
    void aMissingFieldIsNamedByItsSetter() {
        assertEquals("objectType: is required", CNames.argument("object_type: is required"));
        assertEquals("keyWrappingSpecification: uniqueIdentifier: has no text",
            CNames.argument("key_wrapping_specification: unique_identifier: has no text"));
        assertEquals("ClientOptions.caFile: not UTF-8", CNames.argument("ca_file: not UTF-8"));
        assertEquals("host is required", CNames.argument("host is required"));
        // The origin stays first, whatever follows it.
        assertEquals("KMIPKit: objectType: is required", CNames.argument("KMIPKit: object_type: is required"));
        assertEquals("Client.locate: x", CNames.argument("kmip_locate: x"));
        Client client = Client.over(request -> {
            throw new IllegalStateException("nothing is sent");
        }, KmipVersion.V2_1);
        try (client) {
            KmipException missing = assertThrows(KmipException.class, () -> client.create(new CreateRequest()));
            assertEquals(ErrorKind.INVALID_ARGUMENT, missing.kind());
            assertEquals("KMIPKit: objectType: is required", missing.getMessage());
        }
    }

    @Test
    void aGroupOfConstantsIsNamedByItsClass() {
        assertEquals("not one of Encoding.*", CNames.translate("not one of KMIP_ENCODING_*"));
        assertEquals("not one of KmipVersion.*", CNames.translate("not one of KMIP_VERSION_*"));
        assertEquals("not one of TlsVersion.*", CNames.translate("not one of KMIP_TLS_*"));
        assertEquals("not one of AsynchronousIndicator.*", CNames.translate("not one of KMIP_ASYNCHRONOUS_INDICATOR_*"));
        // KMIP_DATA_ is DataKind and Data: it stays.
        assertEquals("not one of KMIP_DATA_*", CNames.translate("not one of KMIP_DATA_*"));
        // Without the *, the prefix is no name.
        assertEquals("KMIP_ENCODING_ alone", CNames.translate("KMIP_ENCODING_ alone"));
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
