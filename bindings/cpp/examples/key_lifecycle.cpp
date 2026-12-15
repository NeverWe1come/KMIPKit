#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto created = client.create_aes_key(256)
        .name("lifecycle-demo")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();
    const std::string id = created.unique_identifier.text;
    std::cout << "Created: " << id << '\n';

    auto attrs = client.get_attributes(id).attribute(Tag::State).send();
    if (auto st = attrs.attributes.state()) {
        std::cout << "Initial state: " << spec::to_string(*st) << '\n';
    }

    client.activate(id).send();
    auto rekeyed = client.re_key(id).send();
    const std::string replacement_id = rekeyed.unique_identifier.text;
    std::cout << "Re-keyed to: " << replacement_id << '\n';

    client.revoke(
        id, Structures::revocation_reason(spec::RevocationReasonCode::Superseded, "rotated"))
        .send();
    client.destroy(id).send();
    client.retire(replacement_id);
    std::cout << "Cleaned up both keys\n";
    return 0;
}
