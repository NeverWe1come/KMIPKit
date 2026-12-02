package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeSet;

/** Typed builder for KMIP 3.0 Create User. */
public final class CreateUserBuilder extends Kmip30BuilderBase<CreateUserBuilder> {
    CreateUserBuilder(KmipClient client, AttributeSet attributes) {
        super(client, Kmip30OperationHandle.createUser(attributes));
    }
    @Override protected CreateUserBuilder self() { return this; }
}
