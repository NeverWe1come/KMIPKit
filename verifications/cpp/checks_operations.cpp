#include "checks.hpp"
#include "kit.hpp"
#include "local.hpp"

namespace kmipkit::verify::checks {

void run_operations(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report) {
    auto exec = [&](const char* row, const CheckBody& body) {
        if (!row_matches_filter(opts, row)) return;
        report.record(Area::Operation, row, cfg_idx, run_check(opts, cfg.transport, cfg.version, body));
    };

    const auto enc_dec = kmipkit::spec::CryptographicUsageMask::Encrypt |
        kmipkit::spec::CryptographicUsageMask::Decrypt;

    exec("Activate", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec, false);
        (void)s.client().activate(id).send();
        return Outcome::pass();
    });
    exec("Add Attribute", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().add_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "grp")).send();
        return Outcome::pass();
    });
    exec("Adjust Attribute", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        kmipkit::AdjustAttributeRequest req{};
        req.unique_identifier = kmipkit::Id::of(id);
        req.attribute_reference = kmipkit::Structures::attribute_reference(kmipkit::Tag::CryptographicLength);
        req.adjustment_type = kmipkit::spec::AdjustmentType::Increment;
        (void)s.client().adjust_attribute(req);
        return Outcome::pass();
    });
    exec("Archive", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().archive({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("Cancel", [](Session& s) {
        kmipkit::CancelRequest req{};
        req.asynchronous_correlation_value = {0x01, 0x02};
        (void)s.client().cancel(req);
        return Outcome::pass();
    });
    exec("Certify", [&](Session& s) {
        auto [priv_id, pub_id] = kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        (void)priv_id;
        auto csr = local::pkcs10_csr_der();
        auto res = s.client()
                       .certify(pub_id)
                       .certificate_request_type(kmipkit::spec::CertificateRequestType::PKCS10)
                       .certificate_request(csr)
                       .send();
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Check", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        kmipkit::CheckRequest req{};
        req.unique_identifier = kmipkit::Id::of(id);
        req.cryptographic_usage_mask = kmipkit::spec::CryptographicUsageMask::Encrypt;
        (void)s.client().check(req);
        return Outcome::pass();
    });
    exec("Create", [&](Session& s) {
        (void)kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec, false);
        return Outcome::pass();
    });
    exec("Create Credential", [](Session& s) {
        kmipkit::CreateCredentialRequest req{};
        req.attributes = kmipkit::Attributes{}.name(kit::unique_name("cred"));
        auto res = s.client().create_credential(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Create Group", [](Session& s) {
        kmipkit::CreateGroupRequest req{};
        req.attributes = kmipkit::Attributes{}.name(kit::unique_name("group"));
        auto res = s.client().create_group(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Create Key Pair", [](Session& s) {
        (void)kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::RSA, 2048, std::nullopt,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify, false);
        return Outcome::pass();
    });
    exec("Create Split Key", [&](Session& s) {
        kmipkit::CreateSplitKeyRequest req{};
        req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
        req.split_key_parts = 3;
        req.split_key_threshold = 2;
        req.split_key_method = kmipkit::spec::SplitKeyMethod::XOR;
        req.attributes.cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
            .cryptographic_length(256)
            .usage(enc_dec);
        auto res = s.client().create_split_key(req);
        for (const auto& uid : res.unique_identifiers) s.track(uid.text);
        return Outcome::pass();
    });
    exec("Create User", [](Session& s) {
        kmipkit::CreateUserRequest req{};
        req.attributes = kmipkit::Attributes{}.name(kit::unique_name("user"));
        auto res = s.client().create_user(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Deactivate", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().deactivate({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("Decapsulate", [](Session& s) {
        kmipkit::DecapsulateRequest req{};
        req.unique_identifier = kmipkit::Id::of("nonexistent");
        req.data = kmipkit::Secret(std::vector<std::uint8_t>{0x00});
        (void)s.client().decapsulate(req);
        return Outcome::pass();
    });
    exec("Decrypt", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto plain = local::random_bytes(16);
        auto enc = s.client().encrypt(id, plain).send();
        auto dec = s.client().decrypt(id, enc.data->span());
        if (enc.iv_counter_nonce) dec.iv(*enc.iv_counter_nonce);
        auto out = dec.send();
        return out.data && out.data->constant_time_equals(plain) ? Outcome::pass() : Outcome::fail("mismatch");
    });
    exec("Delegated Login", [](Session& s) {
        (void)s.client().delegated_login({});
        return Outcome::pass();
    });
    exec("Delete Attribute", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().add_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "del")).send();
        (void)s.client().delete_attribute(id, kmipkit::Tag::ObjectGroup).send();
        return Outcome::pass();
    });
    exec("Derive Key", [&](Session& s) {
        auto id = kit::create_symmetric(
            s, kmipkit::spec::CryptographicAlgorithm::AES, 256,
            kmipkit::spec::CryptographicUsageMask::DeriveKey);
        kmipkit::DeriveKeyRequest req{};
        req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
        req.unique_identifiers = {kmipkit::Id::of(id)};
        req.derivation_method = kmipkit::spec::DerivationMethod::PBKDF2;
        kmipkit::Item dp = kmipkit::Item::structure(kmipkit::Tag::DerivationParameters);
        dp.add(kmipkit::Item::bytes(kmipkit::Tag::Salt, local::random_bytes(16)));
        dp.add(kmipkit::Item::integer(kmipkit::Tag::IterationCount, 1000));
        req.derivation_parameters = std::move(dp);
        req.attributes.cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
            .cryptographic_length(256)
            .usage(enc_dec);
        auto res = s.client().derive_key(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Destroy", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec, false);
        (void)s.client().destroy(id).send();
        return Outcome::pass();
    });
    exec("Discover Versions", [](Session& s) {
        auto res = s.client().discover_versions({});
        return res.protocol_versions.empty() ? Outcome::fail("no versions returned") : Outcome::pass();
    });
    exec("Encapsulate", [](Session& s) {
        kmipkit::EncapsulateRequest req{};
        req.unique_identifier = kmipkit::Id::of("nonexistent");
        (void)s.client().encapsulate(req);
        return Outcome::pass();
    });
    exec("Encrypt", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto enc = s.client().encrypt(id, local::random_bytes(16)).send();
        return enc.data && !enc.data->empty() ? Outcome::pass() : Outcome::fail("empty ciphertext");
    });
    exec("Export", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().export_object({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("Get", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get(id).send();
        return res.object.empty() ? Outcome::fail("empty object") : Outcome::pass();
    });
    exec("Get Attribute List", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attribute_list({.unique_identifier = kmipkit::Id::of(id)});
        return res.attribute_references.empty() ? Outcome::fail("empty list") : Outcome::pass();
    });
    exec("Get Attributes", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().get_attributes(id).attribute(kmipkit::Tag::State).send();
        return res.attributes.empty() ? Outcome::fail("empty attributes") : Outcome::pass();
    });
    exec("Get Constraints", [](Session& s) {
        (void)s.client().get_constraints({});
        return Outcome::pass();
    });
    exec("Get Usage Allocation", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        kmipkit::GetUsageAllocationRequest req{};
        req.unique_identifier = kmipkit::Id::of(id);
        req.usage_limits_count = 1;
        (void)s.client().get_usage_allocation(req);
        return Outcome::pass();
    });
    exec("Hash", [](Session& s) {
        kmipkit::HashRequest req{};
        kmipkit::CryptographicParameters cp{};
        cp.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
        req.cryptographic_parameters = cp.to_item();
        auto data = local::random_bytes(32);
        req.data = kmipkit::OperationData::of(data);
        auto res = s.client().hash(req);
        auto expected = local::digest("SHA256", data);
        return res.data && res.data->constant_time_equals(expected)
            ? Outcome::pass()
            : Outcome::fail("digest mismatch");
    });
    exec("Import", [&](Session& s) {
        auto raw = local::random_bytes(32);
        auto kb = kmipkit::Structures::key_block(
            kmipkit::spec::KeyFormatType::Raw, raw, kmipkit::spec::CryptographicAlgorithm::AES, 256);
        kmipkit::ImportRequest req{};
        req.unique_identifier = kmipkit::Id::of(kit::unique_name("imp"));
        req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
        req.object = kmipkit::Structures::symmetric_key(std::move(kb));
        auto res = s.client().import_object(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Interop", [](Session& s) {
        kmipkit::InteropRequest req{};
        req.interop_function = kmipkit::spec::InteropFunction::Begin;
        req.interop_identifier = "kmipkit-verify-cpp";
        (void)s.client().interop(req);
        return Outcome::pass();
    });
    exec("Join Split Key", [](Session& s) {
        kmipkit::JoinSplitKeyRequest req{};
        req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
        req.unique_identifiers = {kmipkit::Id::of("part1"), kmipkit::Id::of("part2")};
        auto res = s.client().join_split_key(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Locate", [&](Session& s) {
        (void)kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().locate().maximum_items(10).send();
        return res.unique_identifiers.empty() ? Outcome::fail("no objects located") : Outcome::pass();
    });
    exec("Log", [](Session& s) {
        kmipkit::LogRequest req{};
        req.log_message = "kmipkit-verify-cpp log entry";
        (void)s.client().log(req);
        return Outcome::pass();
    });
    exec("Login", [](Session& s) {
        (void)s.client().login({});
        return Outcome::pass();
    });
    exec("Logout", [](Session& s) {
        (void)s.client().logout({});
        return Outcome::pass();
    });
    exec("MAC", [](Session& s) {
        auto id = kit::create_symmetric(
            s, kmipkit::spec::CryptographicAlgorithm::HMACSHA256, 256,
            kmipkit::spec::CryptographicUsageMask::MACGenerate |
                kmipkit::spec::CryptographicUsageMask::MACVerify);
        auto res = s.client().mac(id, local::random_bytes(16)).send();
        return res.mac_data && !res.mac_data->empty() ? Outcome::pass() : Outcome::fail("empty MAC");
    });
    exec("MAC Verify", [](Session& s) {
        auto id = kit::create_symmetric(
            s, kmipkit::spec::CryptographicAlgorithm::HMACSHA256, 256,
            kmipkit::spec::CryptographicUsageMask::MACGenerate |
                kmipkit::spec::CryptographicUsageMask::MACVerify);
        auto data = local::random_bytes(16);
        auto mac = s.client().mac(id, data).send();
        auto ver = s.client().mac_verify(id, data, *mac.mac_data).send();
        return ver.validity_indicator == kmipkit::spec::ValidityIndicator::Valid
            ? Outcome::pass()
            : Outcome::fail("MAC verify invalid");
    });
    exec("Modify Attribute", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto old_attr = kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "old");
        (void)s.client().add_attribute(id, old_attr).send();
        (void)s.client()
            .modify_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "new"))
            .current_attribute(old_attr)
            .send();
        return Outcome::pass();
    });
    exec("Notify", [](Session&) { return Outcome::not_applicable("server-to-client operation"); });
    exec("Obliterate", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec, false);
        (void)s.client().destroy(id).send();
        (void)s.client().obliterate({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("Obtain Lease", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().obtain_lease({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("PKCS#11", [](Session& s) {
        kmipkit::PKCS11Request req{};
        req.function = 1u;
        (void)s.client().pkcs11(req);
        return Outcome::pass();
    });
    exec("Ping", [](Session& s) {
        (void)s.client().ping({});
        return Outcome::pass();
    });
    exec("Poll", [](Session& s) {
        kmipkit::PollRequest req{};
        req.asynchronous_correlation_value = {0x01};
        (void)s.client().poll(req);
        return Outcome::pass();
    });
    exec("Process", [](Session& s) {
        (void)s.client().process({});
        return Outcome::pass();
    });
    exec("Put", [](Session&) { return Outcome::not_applicable("server-to-client operation"); });
    exec("Query", [](Session& s) {
        kmipkit::QueryRequest q{};
        q.query_functions = {kmipkit::spec::QueryFunction::QueryOperations};
        auto res = s.client().query(q);
        return res.operations.empty() ? Outcome::fail("empty operations") : Outcome::pass();
    });
    exec("Query Asynchronous Requests", [](Session& s) {
        (void)s.client().query_asynchronous_requests({});
        return Outcome::pass();
    });
    exec("RNG Retrieve", [](Session& s) {
        kmipkit::RNGRetrieveRequest req{};
        req.data_length = 32;
        auto res = s.client().rng_retrieve(req);
        return res.data.size() == 32 ? Outcome::pass() : Outcome::fail("unexpected RNG length");
    });
    exec("RNG Seed", [](Session& s) {
        kmipkit::RNGSeedRequest req{};
        req.data = kmipkit::Secret(local::random_bytes(32));
        (void)s.client().rng_seed(req);
        return Outcome::pass();
    });
    exec("Re-Provision", [](Session& s) {
        kmipkit::ReProvisionRequest req{};
        req.certificate_request = kmipkit::Item::structure(
            kmipkit::spec::Tag::CertificateRequest,
            {
                kmipkit::Item::enumeration(
                    kmipkit::spec::Tag::CertificateRequestType,
                    static_cast<std::uint32_t>(kmipkit::spec::CertificateRequestType::PKCS10)),
                kmipkit::Item::bytes(
                    kmipkit::spec::Tag::CertificateRequestValue,
                    local::pkcs10_csr_der()),
            });
        auto res = s.client().re_provision(req);
        if (res.unique_identifier && !res.unique_identifier->text.empty()) {
            s.track(res.unique_identifier->text);
        }
        return Outcome::pass();
    });
    exec("Re-certify", [](Session& s) {
        auto cert = kmipkit::Structures::certificate(
            kmipkit::spec::CertificateType::X509, local::self_signed_x509_der());
        auto reg = s.client().register_object(std::move(cert)).name(kit::unique_name("recert")).send();
        s.track(reg.unique_identifier.text);
        kmipkit::ReCertifyRequest req{};
        req.unique_identifier = reg.unique_identifier;
        req.certificate_request_type = kmipkit::spec::CertificateRequestType::PKCS10;
        req.certificate_request_value = local::pkcs10_csr_der();
        auto res = s.client().re_certify(req);
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Re-key", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        auto res = s.client().re_key(id).send();
        s.track(res.unique_identifier.text);
        return Outcome::pass();
    });
    exec("Re-key Key Pair", [](Session& s) {
        auto [priv_id, pub_id] = kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        (void)pub_id;
        auto res = s.client().re_key_key_pair(priv_id).send();
        s.track(res.private_key_unique_identifier.text);
        s.track(res.public_key_unique_identifier.text);
        return Outcome::pass();
    });
    exec("Recover", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().archive({.unique_identifier = kmipkit::Id::of(id)});
        (void)s.client().recover({.unique_identifier = kmipkit::Id::of(id)});
        return Outcome::pass();
    });
    exec("Register", [&](Session& s) {
        (void)kit::register_symmetric(
            s, kmipkit::spec::CryptographicAlgorithm::AES, local::random_bytes(32), enc_dec);
        return Outcome::pass();
    });
    exec("Revoke", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client()
            .revoke(id, kmipkit::Structures::revocation_reason(
                            kmipkit::spec::RevocationReasonCode::CessationOfOperation))
            .send();
        return Outcome::pass();
    });
    exec("Set Attribute", [&](Session& s) {
        auto id = kit::create_symmetric(s, kmipkit::spec::CryptographicAlgorithm::AES, 256, enc_dec);
        (void)s.client().set_attribute(id, kmipkit::Item::text(kmipkit::Tag::ObjectGroup, "set")).send();
        return Outcome::pass();
    });
    exec("Set Constraints", [](Session& s) {
        (void)s.client().set_constraints({});
        return Outcome::pass();
    });
    exec("Set Defaults", [](Session& s) {
        (void)s.client().set_defaults({});
        return Outcome::pass();
    });
    exec("Set Endpoint Role", [](Session& s) {
        kmipkit::SetEndpointRoleRequest req{};
        req.endpoint_role = kmipkit::spec::EndpointRole::Client;
        (void)s.client().set_endpoint_role(req);
        return Outcome::pass();
    });
    exec("Sign", [](Session& s) {
        auto [priv_id, pub_id] = kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        (void)pub_id;
        kmipkit::CryptographicParameters cp{};
        cp.digital_signature_algorithm = kmipkit::spec::DigitalSignatureAlgorithm::ECDSAWithSHA256;
        auto res = s.client().sign(priv_id, local::random_bytes(16)).cryptographic_parameters(cp).send();
        return res.signature_data && !res.signature_data->empty() ? Outcome::pass() : Outcome::fail("empty sig");
    });
    exec("Signature Verify", [](Session& s) {
        auto [priv_id, pub_id] = kit::create_key_pair(
            s, kmipkit::spec::CryptographicAlgorithm::EC, 256, kmipkit::spec::RecommendedCurve::P256,
            kmipkit::spec::CryptographicUsageMask::Sign, kmipkit::spec::CryptographicUsageMask::Verify);
        kmipkit::CryptographicParameters cp{};
        cp.digital_signature_algorithm = kmipkit::spec::DigitalSignatureAlgorithm::ECDSAWithSHA256;
        auto data = local::random_bytes(16);
        auto sig = s.client().sign(priv_id, data).cryptographic_parameters(cp).send();
        auto ver = s.client().signature_verify(pub_id, data, *sig.signature_data).cryptographic_parameters(cp).send();
        return ver.validity_indicator == kmipkit::spec::ValidityIndicator::Valid
            ? Outcome::pass()
            : Outcome::fail("signature verify invalid");
    });
    exec("Validate", [](Session& s) {
        auto cert = kmipkit::Structures::certificate(
            kmipkit::spec::CertificateType::X509, local::self_signed_x509_der());
        auto reg = s.client().register_object(std::move(cert)).name(kit::unique_name("val")).send();
        s.track(reg.unique_identifier.text);
        kmipkit::ValidateRequest req{};
        req.unique_identifiers = {reg.unique_identifier};
        (void)s.client().validate(req);
        return Outcome::pass();
    });
}

} // namespace kmipkit::verify::checks
