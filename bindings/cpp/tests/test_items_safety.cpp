#include "test_harness.hpp"

#include <cstring>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    return run_suite("ItemsAndSafety", {
        {"abi_version_metadata_and_spec_names", [&] {
            check_abi();
            KMIP_CHECK_EQ(abi_version(), kExpectedAbiVersion);
            KMIP_CHECK(has_async());
            KMIP_CHECK(has_probe());

            KMIP_CHECK_EQ(tag_name(Tag::UniqueIdentifier), std::string("Unique Identifier"));
            KMIP_CHECK(tag_in_version(Tag::UniqueIdentifier, Version::V2_1));
            KMIP_CHECK_EQ(
                value_name(Tag::ObjectType, spec::to_raw(spec::ObjectType::SymmetricKey)),
                std::string("Symmetric Key"));
            KMIP_CHECK_EQ(version_name(Version::V2_1), std::string("2.1"));
            KMIP_CHECK_EQ(spec::to_string(spec::CryptographicAlgorithm::AES), std::string("AES"));

            auto mask =
                spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt;
            KMIP_CHECK(spec::has(mask, spec::CryptographicUsageMask::Encrypt));
            KMIP_CHECK(!spec::has(mask, spec::CryptographicUsageMask::Sign));
            KMIP_CHECK(spec::to_string(mask).find("Encrypt") != std::string::npos);

            auto vendors = vendor_products();
            KMIP_CHECK(!vendors.empty());
            KMIP_CHECK(!vendor_product("cosmian").empty());
        }},
        {"item_roundtrip_ttlv_json_xml_and_wipe", [&] {
            Item root = Item::structure(Tag::Attributes);
            root.add(Item::enumeration(Tag::CryptographicAlgorithm, spec::CryptographicAlgorithm::AES));
            root.add(Item::integer(Tag::CryptographicLength, 256));
            root.add(Item::boolean(Tag::Sensitive, true));
            root.add(Item::text(Tag::ObjectGroup, "vault"));
            root.add(Item::bytes(Tag::KeyMaterial, std::vector<std::uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));

            for (Encoding enc : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                auto encoded = root.encode(enc);
                KMIP_CHECK(!encoded.empty());
                auto decoded = Item::decode(enc, encoded);
                KMIP_CHECK_EQ(decoded.tag(), Tag::Attributes);
                KMIP_CHECK_EQ(decoded.count(), std::size_t{5});
                const Item* len_item = decoded.child(Tag::CryptographicLength);
                KMIP_CHECK(len_item != nullptr);
                KMIP_CHECK(len_item->as_integer() == 256);
            }

            KMIP_CHECK(!root.describe().empty());
            root.wipe();
            const Item* km = root.child(Tag::KeyMaterial);
            KMIP_CHECK(km != nullptr);
            KMIP_CHECK(km->as_bytes()->empty());
        }},
        {"secret_wipes_and_constant_time_equals", [&] {
            Secret s1("super-secret-value");
            Secret s2("super-secret-value");
            Secret s3("other-secret-value");
            KMIP_CHECK(s1 == s2);
            KMIP_CHECK(s1 != s3);
            s1.wipe();
            KMIP_CHECK(s1.empty());
        }},
        {"structures_and_cosmian_certificate_attributes", [&] {
            CryptographicParameters cp{};
            cp.block_cipher_mode = spec::BlockCipherMode::GCM;
            cp.tag_length = 16;
            cp.iv_length = 12;
            auto cp_item = cp.to_item();
            KMIP_CHECK_EQ(cp_item.tag(), Tag::CryptographicParameters);
            KMIP_CHECK(cp_item.child(Tag::BlockCipherMode) != nullptr);

            vendors::cosmian::CertificateAttributes ca{};
            ca.subject_cn = "app.example.com";
            ca.subject_o = "Example Corp";
            auto ca_item = ca.to_item();
            KMIP_CHECK(!ca_item.empty());

            auto link = Structures::link(spec::LinkType::PublicKeyLink, "pub-123");
            KMIP_CHECK(Structures::link_type_of(link) == spec::LinkType::PublicKeyLink);
            KMIP_CHECK(Structures::linked_object_of(link) == std::optional<std::string>("pub-123"));
        }},
        {"settings_or_else_merges_only_unset_fields", [&] {
            Settings a{};
            a.mask_names = MaskNames::Number;
            Settings b{};
            b.mask_names = MaskNames::ByName;
            b.tag_names = TagNames::Hexadecimal;
            auto merged = a.or_else(b);
            KMIP_CHECK(merged.mask_names == MaskNames::Number);
            KMIP_CHECK(merged.tag_names == TagNames::Hexadecimal);
        }},
    });
}
