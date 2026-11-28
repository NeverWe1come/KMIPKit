package org.kmipkit.validator;

import org.kmipkit.extensions.ClientBatchItem;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;

/** Explicit inventory of Java public request routes for every operation in the shared catalog. */
public final class JavaRouteInventory {
    private static final Map<String, Route> ROUTES = createRoutes();

    private JavaRouteInventory() { }

    /** Returns a route classification for every operation found in the catalog. */
    public static Map<String, Route> classify(CatalogLoader.Catalog catalog) {
        var operations = new TreeSet<String>();
        for (var testCase : catalog.cases()) {
            String operation = testCase.operation();
            if ("server_exchange".equals(testCase.execution().mode()) && !ROUTES.containsKey(operation)) {
                throw new IllegalArgumentException("Catalog operation has no Java route classification: " + operation);
            }
            operations.add(operation);
        }
        var classified = new LinkedHashMap<String, Route>();
        for (String operation : operations) {
            classified.put(operation, routeFor(operation));
        }
        return Map.copyOf(classified);
    }

    /** Returns a route status for one operation, using an explicit fallback for future catalog additions. */
    public static Route routeFor(String operation) {
        return ROUTES.getOrDefault(operation, new Route(operation, Status.UNCLASSIFIED, "No Java route classification exists."));
    }

    /** Classifies one case while preserving its client-to-server or server-to-client workflow. */
    public static Route routeFor(CatalogLoader.CatalogCase testCase) {
        String workflow = testCase.requires().path("workflow_type").asText();
        if ("server_to_client".equals(workflow)) {
            return new Route(testCase.operation(), Status.WORKFLOW_UNAVAILABLE,
                    "This catalog case requires the Java generic TTLV server-initiated listener and a peer trigger.");
        }
        if ("Set Endpoint Role".equals(testCase.operation())
                && "mutating".equals(testCase.execution().mutation())) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The typed outbound role request requires explicit mutation opt-in.");
        }
        if (JavaKmipDriver.registerCertificateCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver registers and destroys an isolated Certificate object.");
        }
        if (JavaKmipDriver.registerOpaqueCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver registers, reads and destroys an isolated Opaque Object.");
        }
        if (JavaKmipDriver.createSplitKeyCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver creates two isolated split key parts and destroys the returned objects.");
        }
        if (JavaKmipDriver.ownedObjectCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The operation targets a newly created and isolated key.");
        }
        if (JavaKmipDriver.multipartHash(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver checks the correlation and final digest across three exchanges.");
        }
        if (JavaKmipDriver.typedRngCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver checks the returned byte count for a bounded RNG request.");
        }
        if (JavaKmipDriver.readOnlyProbe(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver verifies the response to a bounded Locate or known-answer SHA-256 request.");
        }
        if (JavaKmipDriver.extendedTypedCase(testCase)) {
            return new Route(testCase.operation(), Status.EXECUTABLE_TYPED,
                    "The driver executes the operation through the public Java typed or fluent route.");
        }
        return routeFor(testCase.operation());
    }

    private static Map<String, Route> createRoutes() {
        var routes = new LinkedHashMap<String, Route>();
        executable(routes, "Discover Versions", "discoverVersions");
        executable(routes, "Ping", "ping");
        executable(routes, "Query", "query");
        executable(routes, "Create", "create");
        pendingSafetyClassification(routes, "Log", "log");
        pendingRecipe(routes, "Get Constraints", "getConstraints");
        pendingRecipe(routes, "Get Attribute List", "getAttributeList");

        typed(routes, "Activate", "activate");
        typed(routes, "Add Attribute", "addAttribute");
        typed(routes, "Adjust Attribute", "adjustAttribute");
        typed(routes, "Archive", "archive");
        typed(routes, "Cancel", "cancel");
        typed(routes, "Certify", "certify");
        typed(routes, "Check", "check");
        typed(routes, "Create Key Pair", "createKeyPair");
        typed(routes, "Create Split Key", "createSplitKey");
        typed(routes, "Decrypt", "decrypt");
        typed(routes, "Delegated Login", "delegatedLogin");
        typed(routes, "Delete Attribute", "deleteAttribute");
        typed(routes, "Derive Key", "deriveKey");
        typed(routes, "Destroy", "destroy");
        typed(routes, "Encrypt", "encrypt");
        typed(routes, "Export", "export");
        typed(routes, "Get", "get");
        typed(routes, "Get Attributes", "getAttributes");
        typed(routes, "Get Usage Allocation", "getUsageAllocation");
        typed(routes, "Hash", "hash");
        typed(routes, "Import", "importObject");
        typed(routes, "Interop", "interop");
        typed(routes, "Join Split Key", "joinSplitKey");
        typed(routes, "Locate", "locate");
        typed(routes, "Login", "login");
        typed(routes, "Logout", "logout");
        typed(routes, "MAC", "mac");
        typed(routes, "MAC Verify", "macVerify");
        typed(routes, "Modify Attribute", "modifyAttribute");
        noPublicRoute(routes, "Notify", "Notify is a server-initiated operation outside the client request API.");
        typed(routes, "Obtain Lease", "obtainLease");
        typed(routes, "PKCS#11", "pkcs11");
        typed(routes, "Poll", "poll");
        typed(routes, "Process", "process");
        noPublicRoute(routes, "Put", "The pinned Java package exposes no public Put request constructor.");
        typed(routes, "Query Asynchronous Requests", "queryAsyncRequests");
        typed(routes, "Re-Provision", "reprovision");
        typed(routes, "Re-certify", "recertify");
        typed(routes, "Re-key", "rekey");
        typed(routes, "Re-key Key Pair", "rekeyKeyPair");
        typed(routes, "Recover", "recover");
        typed(routes, "Register", "register");
        typed(routes, "Revoke", "revoke");
        typed(routes, "RNG Retrieve", "rngRetrieve");
        typed(routes, "RNG Seed", "rngSeed");
        typed(routes, "Set Attribute", "setAttribute");
        typed(routes, "Set Constraints", "setConstraints");
        typed(routes, "Set Defaults", "setDefaults");
        typed(routes, "Set Endpoint Role", "setEndpointRole");
        typed(routes, "Create Group", "createGroupFromAttributes");
        typed(routes, "Create User", "createUserFromAttributes");
        typed(routes, "Create Credential", "createCredentialFromFields");
        typed(routes, "Deactivate", "deactivateFromFields");
        typed(routes, "Obliterate", "obliterateFromIdentifier");
        typed(routes, "Encapsulate", "encapsulateFromFields");
        typed(routes, "Decapsulate", "decapsulateFromFields");
        typed(routes, "Sign", "sign");
        typed(routes, "Signature Verify", "signatureVerify");
        typed(routes, "Validate", "validate");
        return Map.copyOf(routes);
    }

    private static void executable(Map<String, Route> routes, String operation, String method) {
        requirePublicFactory(method);
        routes.put(operation, new Route(operation, Status.EXECUTABLE_TYPED,
                "JavaKmipDriver sends this typed request and verifies its typed response."));
    }

    private static void typed(Map<String, Route> routes, String operation, String method) {
        requirePublicFactory(method);
        routes.put(operation, new Route(operation, Status.TYPED_API_PENDING,
                "The pinned Java package exposes ClientBatchItem." + method
                        + ", but this catalog case still needs an executable recipe and verifiable fixture."));
    }

    private static void pendingRecipe(Map<String, Route> routes, String operation, String method) {
        requirePublicFactory(method);
        routes.put(operation, new Route(operation, Status.TYPED_API_PENDING,
                "ClientBatchItem." + method + " is available, but the catalog case requires an isolated "
                        + "object fixture, response assertions, and cleanup that are not implemented yet."));
    }

    private static void pendingSafetyClassification(Map<String, Route> routes, String operation, String method) {
        requirePublicFactory(method);
        routes.put(operation, new Route(operation, Status.TYPED_API_PENDING,
                "ClientBatchItem." + method + " is available, but KMIP 2.1 §6.1.29 writes the message to the "
                        + "server log while the shared catalog marks this case read_only; it stays pending until "
                        + "the shared contract requires explicit mutation opt-in."));
    }

    private static void payloadOnly(Map<String, Route> routes, String operation, String requestType) {
        routes.put(operation, new Route(operation, Status.PAYLOAD_ONLY,
                "The Java package exposes " + requestType
                        + " payload construction, but not a ClientBatchItem route for sending it."));
    }

    private static void noPublicRoute(Map<String, Route> routes, String operation, String reason) {
        routes.put(operation, new Route(operation, Status.NO_PUBLIC_ROUTE, reason));
    }

    private static void requirePublicFactory(String methodName) {
        for (Method method : ClientBatchItem.class.getMethods()) {
            if (method.getName().equals(methodName) && Modifier.isStatic(method.getModifiers())) return;
        }
        throw new IllegalStateException("Pinned Java package is missing expected public request factory: " + methodName);
    }

    /** Request construction and transmission state visible to the independent consumer. */
    public enum Status {
        EXECUTABLE_TYPED,
        TYPED_API_PENDING,
        PAYLOAD_ONLY,
        NO_PUBLIC_ROUTE,
        WORKFLOW_UNAVAILABLE,
        UNCLASSIFIED
    }

    /** Auditable route status and a user-safe reason for its current coverage state. */
    public record Route(String operation, Status status, String reason) { }
}
