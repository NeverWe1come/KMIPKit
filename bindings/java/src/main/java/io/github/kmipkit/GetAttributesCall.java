package io.github.kmipkit;

import java.util.ArrayList;
import java.util.List;

/**
 * The shortcut of <em>Get Attributes</em>: what {@code getAttributes(id)}
 * returns. Without {@link #attribute(int)} or {@link #attribute(Item)} the
 * server returns every attribute of the object.
 * Rust: {@code Call<GetAttributesRequest>}.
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
     * Asks for the attribute of this tag (a standard one, or one with a tag
     * of a vendor): one more <em>Attribute Reference</em>.
     * Rust: {@code .attribute(tag)}.
     *
     * @param attributeTag the attribute ({@link io.github.kmipkit.spec.Tag}: {@code Tag.STATE}...)
     * @return this shortcut
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the number is not a tag
     */
    public GetAttributesCall<T> attribute(int attributeTag) {
        return add(Starts.attributeReference(attributeTag));
    }

    /**
     * Asks for the attribute an <em>Attribute Reference</em> item names,
     * sent as it is: a vendor's attribute by its vendor and name,
     * {@code Item.structure(Tag.ATTRIBUTE_REFERENCE, Item.text(Tag.VENDOR_IDENTIFICATION, "example"), Item.text(Tag.ATTRIBUTE_NAME, "tier"))}.
     * Rust: {@code .attribute(AttributeReference::Vendor {..})}.
     *
     * @param attributeReference the <em>Attribute Reference</em>, an item with the tag {@code Tag.ATTRIBUTE_REFERENCE}
     * @return this shortcut
     */
    public GetAttributesCall<T> attribute(Item attributeReference) {
        return add(Starts.attributeReference(attributeReference));
    }

    private GetAttributesCall<T> add(Item reference) {
        List<Item> references = request().attributeReferences() == null
            ? new ArrayList<>()
            : new ArrayList<>(request().attributeReferences());
        references.add(reference);
        request().attributeReferences(references);
        return this;
    }
}
