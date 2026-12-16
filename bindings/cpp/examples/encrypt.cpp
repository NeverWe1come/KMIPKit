#include "common.hpp"

#include <iostream>
#include <vector>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto created = client.create_aes_key(256)
        .name("encrypt-demo")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();
    const std::string key_id = created.unique_identifier.text;
    client.activate(key_id).send();

    CryptographicParameters gcm{};
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.random_iv = true;
    gcm.iv_length = 96;   // bits
    gcm.tag_length = 16;  // bytes

    const std::vector<std::uint8_t> plain = {'s', 'e', 'c', 'r', 'e', 't'};
    const std::vector<std::uint8_t> aad = {'h', 'd', 'r'};

    auto enc = client.encrypt(key_id, plain)
        .cryptographic_parameters(gcm)
        .authenticated_encryption_additional_data(aad)
        .send();

    auto dec_call = client.decrypt(key_id, enc.data.value().span())
        .cryptographic_parameters(gcm)
        .authenticated_encryption_additional_data(aad);
    if (enc.iv_counter_nonce) dec_call.iv(*enc.iv_counter_nonce);
    if (enc.authenticated_encryption_tag) {
        dec_call.authenticated_encryption_tag(*enc.authenticated_encryption_tag);
    }
    auto dec = dec_call.send();
    const bool same = dec.data.value().constant_time_equals(plain);
    std::cout << (same ? "Decrypted what was encrypted\n" : "Decrypted something else\n");

    client.retire(key_id);
    return same ? 0 : 1;
}
