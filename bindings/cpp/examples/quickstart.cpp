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
    std::cout << "Created AES-256 key: " << key_id << '\n';

    client.activate(key_id).send();

    const std::string_view message = "Hello from KMIPKit C++20";
    std::span<const std::uint8_t> plain(
        reinterpret_cast<const std::uint8_t*>(message.data()), message.size());

    auto enc = client.encrypt(key_id, plain).send();
    auto dec_call = client.decrypt(key_id, enc.data->span());
    if (enc.iv_counter_nonce) {
        dec_call.iv(*enc.iv_counter_nonce);
    }
    auto dec = dec_call.send();
    std::cout << "Decrypted: " << dec.data->to_utf8() << '\n';

    client.retire(
        key_id,
        Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
    std::cout << "Retired key: " << key_id << '\n';
    return 0;
}
