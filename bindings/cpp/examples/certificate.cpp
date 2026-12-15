#include "common.hpp"

#include <iostream>
#include <vector>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    // Placeholder DER bytes for demonstration; supply a real X.509 DER certificate in production.
    const std::vector<std::uint8_t> der_bytes = {0x30, 0x82, 0x01, 0x00};
    auto cert_obj = Structures::certificate(spec::CertificateType::X509, der_bytes);

    auto reg = client.register_object(std::move(cert_obj))
        .name("service-cert")
        .send();
    const std::string cert_id = reg.unique_identifier.text;
    std::cout << "Registered certificate: " << cert_id << '\n';

    auto got = client.get(cert_id).send();
    std::cout << "Retrieved certificate object type: "
              << spec::to_string(got.object_type) << '\n';

    client.retire(cert_id);
    return 0;
}
