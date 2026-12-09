package io.github.kmipkit;

import java.util.ArrayList;
import java.util.List;

/**
 * The shortcut of <em>Get Attributes</em>: what {@code getAttributes(id)}
 * returns. Without {@link #attribute(int)} the server returns every
 * attribute of the object. Rust: {@code Call<GetAttributesRequest>}.
 *
 * <pre>{@code
 * GetAttributesResponse some = client.getAttributes(key)
 *     .attribute(Tag.STATE)
 *     .attribute(Tag.CRYPTOGRAPHIC_LENGTH)
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link GetAttributesResponse}, or its future
 */
public final class GetAttributesCall<T> extends Shortcut<GetAttributesRequest, T, GetAttributesCall<T>> {
    GetAttributesCall(GetAttributesRequest request, Via<GetAttributesRequest, T> via) {
        super(request, via);
    }

    @Override
    GetAttributesCall<T> self() {
        return this;
    }

    /**
     * Asks for this standard attribute: one more <em>Attribute
     * Reference</em>. Rust: {@code .attribute(tag)}.
     *
     * @param attributeTag the attribute ({@link io.github.kmipkit.spec.Tag}: {@code Tag.STATE}...)
     * @return this shortcut
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the number is not a tag
     */
    public GetAttributesCall<T> attribute(int attributeTag) {
        Item reference = Starts.attributeReference(attributeTag);
        List<Item> references = request().attributeReferences() == null
            ? new ArrayList<>()
            : new ArrayList<>(request().attributeReferences());
        references.add(reference);
        request().attributeReferences(references);
        return this;
    }
}
