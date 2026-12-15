#include "kmipkit/structures.hpp"
#include "kmipkit/vendors/cosmian.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

Item CryptographicParameters::to_item() const {
    detail::Arena arena;
    kmip_cryptographic_parameters c = {};
    c.size = sizeof(c);
    if (block_cipher_mode) c.block_cipher_mode = spec::to_raw(*block_cipher_mode);
    if (padding_method) c.padding_method = spec::to_raw(*padding_method);
    if (hashing_algorithm) c.hashing_algorithm = spec::to_raw(*hashing_algorithm);
    if (key_role_type) c.key_role_type = spec::to_raw(*key_role_type);
    if (digital_signature_algorithm) {
        c.digital_signature_algorithm = spec::to_raw(*digital_signature_algorithm);
    }
    if (cryptographic_algorithm) {
        c.cryptographic_algorithm = spec::to_raw(*cryptographic_algorithm);
    }
    c.random_iv = arena.optional_bool(random_iv);
    c.iv_length = arena.optional_i32(iv_length);
    c.tag_length = arena.optional_i32(tag_length);
    c.fixed_field_length = arena.optional_i32(fixed_field_length);
    c.invocation_field_length = arena.optional_i32(invocation_field_length);
    c.counter_length = arena.optional_i32(counter_length);
    c.initial_counter_value = arena.optional_i32(initial_counter_value);
    c.salt_length = arena.optional_i32(salt_length);
    if (mask_generator) c.mask_generator = spec::to_raw(*mask_generator);
    if (mask_generator_hashing_algorithm) {
        c.mask_generator_hashing_algorithm = spec::to_raw(*mask_generator_hashing_algorithm);
    }
    c.p_source = arena.bytes(p_source);
    c.trailer_field = arena.optional_i32(trailer_field);
    if (kem_algorithm) c.kem_algorithm = spec::to_raw(*kem_algorithm);
    c.deterministic = arena.optional_bool(deterministic);
    c.context_string = arena.bytes(context_string);
    c.input_key_material = arena.bytes(input_key_material);
    c.internal = arena.optional_bool(internal);
    c.external_mu = arena.optional_bool(external_mu);
    c.random = arena.bytes(random);

    kmip_item* raw = kmip_item_cryptographic_parameters(&c);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

namespace Structures {

Item cryptographic_parameters(const CryptographicParameters& params) {
    return params.to_item();
}

Item cryptographic_domain_parameters(spec::RecommendedCurve curve, std::int32_t q_length) {
    kmip_item* raw = kmip_item_cryptographic_domain_parameters(spec::to_raw(curve), q_length);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item key_block(
    spec::KeyFormatType format,
    std::span<const std::uint8_t> material,
    std::optional<spec::CryptographicAlgorithm> algorithm,
    std::optional<std::int32_t> length) {
    kmip_item* raw = kmip_item_key_block(
        spec::to_raw(format),
        material.data(),
        material.size(),
        algorithm ? spec::to_raw(*algorithm) : 0u,
        length.value_or(0));
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item symmetric_key(Item key_block_item) {
    kmip_item* kb = detail::to_c_item(key_block_item);
    kmip_item* raw = kmip_item_symmetric_key(kb);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item public_key(Item key_block_item) {
    kmip_item* kb = detail::to_c_item(key_block_item);
    kmip_item* raw = kmip_item_public_key(kb);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item private_key(Item key_block_item) {
    kmip_item* kb = detail::to_c_item(key_block_item);
    kmip_item* raw = kmip_item_private_key(kb);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item certificate(spec::CertificateType type, std::span<const std::uint8_t> value) {
    kmip_item* raw = kmip_item_certificate(spec::to_raw(type), value.data(), value.size());
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item secret_data(spec::SecretDataType type, Item key_block_item) {
    kmip_item* kb = detail::to_c_item(key_block_item);
    kmip_item* raw = kmip_item_secret_data(spec::to_raw(type), kb);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item opaque_object(std::uint32_t opaque_data_type, std::span<const std::uint8_t> value) {
    Item obj = Item::structure(Tag::OpaqueObject);
    obj.add(Item::enumeration(Tag::OpaqueDataType, opaque_data_type));
    obj.add(Item::bytes(Tag::OpaqueDataValue, value));
    return obj;
}

Item revocation_reason(spec::RevocationReasonCode code, std::optional<std::string_view> message) {
    std::string msg;
    const char* msg_ptr = nullptr;
    if (message.has_value()) {
        msg = std::string(*message);
        msg_ptr = msg.c_str();
    }
    kmip_item* raw = kmip_item_revocation_reason(spec::to_raw(code), msg_ptr);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item link(spec::LinkType type, std::string_view linked_object_identifier, Version version) {
    std::string id(linked_object_identifier);
    kmip_item* raw =
        kmip_item_link(spec::to_raw(type), id.c_str(), static_cast<std::uint32_t>(version));
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item name(std::string_view value) {
    std::string v(value);
    kmip_item* raw = kmip_item_name(v.c_str());
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item attribute_reference(Tag tag) {
    kmip_item* raw = kmip_item_attribute_reference(spec::to_raw(tag));
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item custom_attribute_reference(std::string_view name_value) {
    std::string n(name_value);
    kmip_item* raw = kmip_item_name_reference(spec::to_raw(Tag::AttributeReference), n.c_str());
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item unique_identifier(std::string_view value, Version version) {
    std::string v(value);
    kmip_item* raw = kmip_item_unique_identifier(
        spec::to_raw(Tag::UniqueIdentifier), v.c_str(), static_cast<std::uint32_t>(version));
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

Item username_password_credential(std::string_view username, std::string_view password) {
    Item cred_value = Item::structure(Tag::CredentialValue);
    cred_value.add(Item::text(Tag::Username, std::string(username)));
    cred_value.add(Item::text(Tag::Password, std::string(password)));

    Item cred = Item::structure(Tag::Credential);
    cred.add(Item::enumeration(Tag::CredentialType, spec::CredentialType::UsernameAndPassword));
    cred.add(std::move(cred_value));
    return cred;
}

Item key_wrapping_specification(
    spec::WrappingMethod method,
    std::string_view encryption_key_id,
    std::optional<CryptographicParameters> encryption_params,
    std::optional<spec::EncodingOption> encoding_option) {
    Item spec_item = Item::structure(Tag::KeyWrappingSpecification);
    spec_item.add(Item::enumeration(Tag::WrappingMethod, method));

    Item enc_info = Item::structure(Tag::EncryptionKeyInformation);
    enc_info.add(Item::text(Tag::UniqueIdentifier, std::string(encryption_key_id)));
    if (encryption_params.has_value()) {
        enc_info.add(encryption_params->to_item());
    }
    spec_item.add(std::move(enc_info));

    if (encoding_option.has_value()) {
        spec_item.add(Item::enumeration(Tag::EncodingOption, *encoding_option));
    }
    return spec_item;
}

std::optional<spec::ObjectType> object_type_of(const Item& object) noexcept {
    if (object.empty()) {
        return std::nullopt;
    }
    kmip_item* raw = detail::to_c_item(object);
    if (raw == nullptr) {
        return std::nullopt;
    }
    const std::uint32_t ot = kmip_item_object_type(raw);
    kmip_item_free(raw);
    if (ot == 0u) {
        return std::nullopt;
    }
    return static_cast<spec::ObjectType>(ot);
}

std::optional<spec::LinkType> link_type_of(const Item& link_item) noexcept {
    if (link_item.empty()) {
        return std::nullopt;
    }
    kmip_item* raw = detail::to_c_item(link_item);
    if (raw == nullptr) {
        return std::nullopt;
    }
    const std::uint32_t lt = kmip_item_link_type(raw);
    kmip_item_free(raw);
    if (lt == 0u) {
        return std::nullopt;
    }
    return static_cast<spec::LinkType>(lt);
}

std::optional<std::string> linked_object_of(const Item& link_item) {
    if (link_item.empty()) {
        return std::nullopt;
    }
    kmip_item* raw = detail::to_c_item(link_item);
    if (raw == nullptr) {
        return std::nullopt;
    }
    char* id = kmip_item_copy_linked_object(raw);
    kmip_item_free(raw);
    if (id == nullptr) {
        return std::nullopt;
    }
    std::string out(id);
    kmip_string_free(id);
    return out;
}

} // namespace Structures

namespace vendors::cosmian {

Item CertificateAttributes::to_item() const {
    detail::Arena arena;
    kmip_cosmian_certificate_attributes c = {};
    c.size = sizeof(c);
    c.subject_cn = arena.optional_text(subject_cn);
    c.subject_o = arena.optional_text(subject_o);
    c.subject_ou = arena.optional_text(subject_ou);
    c.subject_email = arena.optional_text(subject_email);
    c.subject_c = arena.optional_text(subject_c);
    c.subject_st = arena.optional_text(subject_st);
    c.subject_l = arena.optional_text(subject_l);
    c.subject_uid = arena.optional_text(subject_uid);
    c.subject_serial_number = arena.optional_text(subject_serial_number);
    c.subject_title = arena.optional_text(subject_title);
    c.subject_dc = arena.optional_text(subject_dc);
    c.subject_dn_qualifier = arena.optional_text(subject_dn_qualifier);
    c.issuer_cn = arena.optional_text(issuer_cn);
    c.issuer_o = arena.optional_text(issuer_o);
    c.issuer_ou = arena.optional_text(issuer_ou);
    c.issuer_email = arena.optional_text(issuer_email);
    c.issuer_c = arena.optional_text(issuer_c);
    c.issuer_st = arena.optional_text(issuer_st);
    c.issuer_l = arena.optional_text(issuer_l);
    c.issuer_uid = arena.optional_text(issuer_uid);
    c.issuer_serial_number = arena.optional_text(issuer_serial_number);
    c.issuer_title = arena.optional_text(issuer_title);
    c.issuer_dc = arena.optional_text(issuer_dc);
    c.issuer_dn_qualifier = arena.optional_text(issuer_dn_qualifier);

    kmip_item* raw = kmip_item_cosmian_certificate_attributes(&c);
    Item out = detail::get_item(raw);
    kmip_item_free(raw);
    return out;
}

} // namespace vendors::cosmian

} // namespace kmipkit
