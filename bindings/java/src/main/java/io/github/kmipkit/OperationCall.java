package io.github.kmipkit;

/**
 * The shortcut of an operation that has nothing to refine: what
 * {@code activate(id)}, {@code destroy(id)}, {@code addAttribute(id, attribute)},
 * {@code setAttribute(id, attribute)}, {@code deleteAttribute(id, tag)} and
 * {@code reKeyKeyPair(privateKeyId)} return. It has the methods of every
 * shortcut: {@link #send()}, {@link #request()}, {@link #with}, {@link #call},
 * {@link #validate()}, {@link #preview()}. Rust: {@code kmipkit::client::Call}
 * of the same operation.
 *
 * @param <Q> the request of the operation ({@link ActivateRequest}...)
 * @param <T> what {@link #send()} returns
 */
public final class OperationCall<Q extends Request<?>, T> extends Shortcut<Q, T, OperationCall<Q, T>> {
    OperationCall(Q request, Via<Q, T> via) {
        super(request, via);
    }

    @Override
    OperationCall<Q, T> self() {
        return this;
    }
}
