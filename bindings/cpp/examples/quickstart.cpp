#include "common.hpp"

#include <iostream>
#include <string_view>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto created = client.create_aes_key(256)
        .name("kmipkit-cpp-quickstart")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();
    const std::string key_id = created.unique_identifier.text;
    std::cout << "Created AES-256 key: " << examples::escaped(key_id) << '\n';

    client.activate(key_id).send();

    const std::string_view message = "Hello from KMIPKit C++20";
    std::span<const std::uint8_t> plain(
        reinterpret_cast<const std::uint8_t*>(message.data()), message.size());

    auto enc = client.encrypt(key_id, plain).send();
    // What an answer may leave out is an optional; `value()` throws if it did.
    auto dec_call = client.decrypt(key_id, enc.data.value().span());
    if (enc.iv_counter_nonce) {
        dec_call.iv(*enc.iv_counter_nonce);
    }
    if (enc.authenticated_encryption_tag) {
        dec_call.authenticated_encryption_tag(*enc.authenticated_encryption_tag);
    }
    auto dec = dec_call.send();
    const bool same = dec.data.value().constant_time_equals(plain);
    std::cout << (same ? "Decrypted what was encrypted\n" : "Decrypted something else\n");

    client.retire(
        key_id,
        Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
    std::cout << "Retired key: " << examples::escaped(key_id) << '\n';
    return same ? 0 : 1;
}
