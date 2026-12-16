#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto kek = client.create_aes_key(256)
        .name("wrap-kek")
        .usage(spec::CryptographicUsageMask::WrapKey | spec::CryptographicUsageMask::UnwrapKey)
        .send();
    auto dek = client.create_aes_key(256)
        .name("wrap-dek")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();

    client.activate(kek.unique_identifier.text).send();
    client.activate(dek.unique_identifier.text).send();

    CryptographicParameters wrap_params{};
    wrap_params.block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap;

    auto wrap_spec = Structures::key_wrapping_specification(
        spec::WrappingMethod::Encrypt,
        kek.unique_identifier.text,
        wrap_params,
        std::nullopt,
        client.version()); // KMIP 3.0 gives the identifier another type.

    auto wrapped = client.get(dek.unique_identifier.text)
        .key_wrapping_specification(wrap_spec)
        .send();
    std::cout << "Wrapped object description:\n" << wrapped.object.describe() << '\n';

    client.retire(dek.unique_identifier.text);
    client.retire(kek.unique_identifier.text);
    return 0;
}
