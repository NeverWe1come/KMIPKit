#include "test_harness.hpp"

#include <algorithm>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    auto server = TestServer::start();

    return run_suite("Shortcuts", {
        {"create_activate_get_attributes_locate_crypto_and_retire", [&] {
            auto opts = server.tls_options();
            opts.unreadable_attributes = UnreadableAttributes::Keep;
            auto client = Client::connect(opts);

            auto created = client.create_aes_key(256)
                .name("shortcut-aes")
                .usage(spec::CryptographicUsageMask::Encrypt |
                       spec::CryptographicUsageMask::Decrypt)
                .send();
            const std::string id = created.unique_identifier.text;
            KMIP_CHECK(!id.empty());

            // Preview & validate through shortcut
            auto get_call = client.get_attributes(id)
                .attribute(Tag::State)
                .attribute(Tag::Name);
            get_call.validate();
            KMIP_CHECK(!get_call.preview().empty());

            auto pre_attrs = get_call.send();
            KMIP_CHECK(pre_attrs.attributes.state() == spec::State::PreActive);
            KMIP_CHECK(pre_attrs.attributes.name() == std::optional<std::string>("shortcut-aes"));

            client.activate(id).send();
            auto active_attrs = client.get_attributes(id).attribute(Tag::State).send();
            KMIP_CHECK(active_attrs.attributes.state() == spec::State::Active);

            // Locate by name
            auto located = client.locate().name("shortcut-aes").maximum_items(10).send();
            bool found = false;
            for (const auto& lid : located.unique_identifiers) {
                if (lid.text == id) found = true;
            }
            KMIP_CHECK(found);

            // Get object
            auto got = client.get(id).send();
            KMIP_CHECK(!got.object.empty());

            // Encrypt + Decrypt via shortcuts
            const std::vector<std::uint8_t> plain = {1, 2, 3, 4, 5, 6, 7, 8};
            auto enc = client.encrypt(id, plain).send();
            KMIP_CHECK(enc.data.has_value());
            auto dec_call = client.decrypt(id, enc.data->span());
            if (enc.iv_counter_nonce) {
                dec_call.iv(*enc.iv_counter_nonce);
            }
            auto dec = dec_call.send();
            KMIP_CHECK(dec.data.has_value());
            KMIP_CHECK(dec.data->constant_time_equals(plain));

            // Add / Set / Delete attribute shortcuts
            client.add_attribute(id, Item::text(Tag::ObjectGroup, "cpp-group")).send();
            client.delete_attribute(id, Tag::ObjectGroup).send();

            // Revoke & Destroy via shortcuts
            client.revoke(
                id,
                Structures::revocation_reason(
                    spec::RevocationReasonCode::CessationOfOperation, "done"))
                .send();
            client.destroy(id).send();
        }},
        {"register_shortcut_infers_object_type", [&] {
            auto client = Client::connect(server.tls_options());
            std::vector<std::uint8_t> raw_key(32, 0x42);
            auto kb = Structures::key_block(
                spec::KeyFormatType::Raw, raw_key, spec::CryptographicAlgorithm::AES, 256);
            auto sym = Structures::symmetric_key(std::move(kb));

            auto reg = client.register_object(std::move(sym))
                .name("registered-cpp-key")
                .usage(spec::CryptographicUsageMask::Encrypt |
                       spec::CryptographicUsageMask::Decrypt)
                .send();
            KMIP_CHECK(!reg.unique_identifier.empty());
            KMIP_CHECK(
                client.key_bytes(client.get(reg.unique_identifier.text).send().object) ==
                Secret(raw_key));
            client.retire(reg.unique_identifier.text);

            (void)error_of([&] {
                (void)client.register_object(Structures::name("not a managed object"));
            });
        }},
        {"calls_carry_what_they_are_given", [&] {
            auto client = Client::over(std::make_unique<LoopBack>());
            const auto attributes =
                Attributes{}.add_raw(Item::text(Tag::ObjectGroup, "a")).object_group("b");
            const auto create = client.create(spec::ObjectType::SymmetricKey).attributes(attributes);
            KMIP_CHECK(create.request().attributes.is_raw(0));
            KMIP_CHECK(!create.request().attributes.is_raw(1));

            KMIP_CHECK(client.re_key("k").name("n").request().attributes->name() == "n");
            KMIP_CHECK(client.certify("k").name("n").request().attributes->name() == "n");
            const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048)
                                  .attribute(Item::text(Tag::ObjectGroup, "g"));
            KMIP_CHECK(pair.request().common_attributes->get(Tag::ObjectGroup) != nullptr);
            const auto revoke =
                client
                    .revoke("k", Structures::revocation_reason(
                                     spec::RevocationReasonCode::KeyCompromise))
                    .compromised_at(std::chrono::system_clock::time_point(std::chrono::seconds(7)));
            KMIP_CHECK(revoke.request().compromise_occurrence_date == 7);
        }},
    });
}
