package io.github.kmipkit;

/**
 * A function asked about every request message before it leaves
 * ({@link ClientOptions#requestHook}, {@link Client#setRequestHook},
 * {@link AsyncPool#setRequestHook}): to send it, refuse it, or send it with fields added (docs/request-hook.md).
 *
 * <pre>{@code
 * // No key may be destroyed through this connection.
 * RequestHook noDestroy = message -> {
 *     for (Item item : message.childrenWith(Tag.BATCH_ITEM)) {
 *         Item operation = item.child(Tag.OPERATION);
 *         if (operation != null && operation.enumerationValue() == Operation.DESTROY) {
 *             return Verdict.refuse("this program never destroys keys");
 *         }
 *     }
 *     return Verdict.send();
 * };
 * }</pre>
 *
 * <p>It is called by the thread that makes the call: by every client of a
 * {@link Pool}, perhaps several at once, and by the library's thread for an
 * {@link AsyncPool}, but for {@link AsyncPool#validateRequest} and
 * {@link AsyncPool#previewRequest}, which call it on their caller's thread,
 * perhaps at the same time. So it must be safe to call from several threads,
 * must be quick, must not block, and must not use the client it was given to,
 * nor wait for an answer of the pool. What it throws, or a null it returns,
 * refuses the request, with what went wrong as its reason: a request the rule
 * could not judge is not sent.
 */
@FunctionalInterface
public interface RequestHook {
    /**
     * What to do with a request message.
     *
     * @param message the request message, as it will be sent, without the
     *     credentials of its header
     * @return what to do with it
     */
    Verdict check(Item message);
}
