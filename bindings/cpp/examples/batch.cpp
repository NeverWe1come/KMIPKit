#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto batch = client.batch();
    batch.error_continuation(spec::BatchErrorContinuationOption::Stop);

    auto create_req = client.create_aes_key(256)
        .name("batch-example")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .into_request();
    auto r_create = batch.add(create_req);
    auto r_activate = batch.add_activate({.unique_identifier = Batch::id_placeholder()});

    auto results = batch.send();
    auto created = results.get(r_create);
    auto activated = results.get(r_activate);
    std::cout << "Created and activated in one round trip: "
              << examples::escaped(activated.unique_identifier.text) << '\n';

    client.retire(created.unique_identifier.text);
    return 0;
}
