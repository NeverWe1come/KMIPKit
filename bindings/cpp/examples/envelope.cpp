// Envelope encryption: seal data here with a key of its own, used once, that a key of the KMS
// protects. The KMS sees 32 bytes per message, never the data, and its key never leaves it.
// The context is not stored: data opens only with the context it was sealed with.
// docs/envelope.md says when to use this, and how.
#include "common.hpp"

#include <iostream>
#include <string>
#include <vector>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    const std::string key = client.create_aes_key(256)
        .name("envelope-demo")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send()
        .unique_identifier.text;
    client.activate(key).send();

    int status = 0;
    try {
        const std::string iban = "ES91 2100 0418 4502 0005 1332";
        const Envelope envelope{key};
        // One Encrypt of the KMS: it encrypts the data key, not the data.
        const std::vector<std::uint8_t> sealed = envelope.seal(
            client, std::vector<std::uint8_t>(iban.begin(), iban.end()), "table=users;column=iban");
        // What the sealed data says of itself, without the KMS.
        const SealedInfo info = Envelope::info(sealed);
        std::cout << iban.size() << " bytes sealed to " << sealed.size() << ", under the KMS key "
                  << (info.key == key ? std::string("created here") : info.key) << "\n";

        // One Decrypt of the KMS. A Secret erases itself.
        const Secret opened = envelope.open(client, sealed, "table=users;column=iban");
        std::cout << "opened: "
                  << std::string(reinterpret_cast<const char*>(opened.data()), opened.size()) << "\n";

        // With another context it does not open.
        try {
            (void)envelope.open(client, sealed, "table=users;column=name");
            std::cout << "with another context: opened\n";
            status = 1;
        } catch (const IntegrityError& moved) {
            std::cout << "with another context: " << to_string(moved.kind()) << "\n";
        }
    } catch (const Error& error) {
        std::cerr << "error: " << error.what() << "\n";
        status = 1;
    }
    client.retire(key);
    return status;
}
