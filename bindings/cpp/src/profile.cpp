#include "kmipkit/profile.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

Profile profile_from_c_impl(const void* raw) {
    const auto* p = static_cast<const kmip_profile*>(raw);
    Profile out{};
    if (p == nullptr) {
        return out;
    }
    out.product_ = detail::get_text(kmip_profile_product(p));
    out.version_ = detail::get_text(kmip_profile_version(p));
    out.name_ = detail::get_text(kmip_profile_name(p));
    out.vendor_ = detail::get_text(kmip_profile_vendor(p));
    out.source_ = detail::get_text(kmip_profile_source(p));
    out.built_in_ = kmip_profile_built_in(p);

    kmip_profile_identity ident = {};
    ident.size = sizeof(ident);
    if (kmip_profile_identifies(p, &ident)) {
        ProfileIdentity pi{};
        pi.vendor_identification = detail::get_text(ident.vendor_identification);
        pi.server_name = detail::get_text(ident.server_name);
        pi.product_name = detail::get_text(ident.product_name);
        pi.version_from = static_cast<VersionFrom>(ident.version_from);
        out.identifies_ = std::move(pi);
    }

    const std::size_t count = kmip_profile_entry_count(p);
    out.entries_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const kmip_profile_entry* e = kmip_profile_entry_at(p, i);
        if (e == nullptr) {
            continue;
        }
        ProfileEntry entry{};
        entry.setting = detail::get_text(e->setting);
        entry.value = e->value;
        entry.value_name = detail::get_text(e->value_name);
        entry.since = detail::get_text(e->since);
        entry.until = detail::get_text(e->until);
        entry.note.date = detail::get_text(e->date);
        entry.note.change = detail::get_text(e->change);
        entry.note.reason = detail::get_text(e->reason);
        entry.note.standard = detail::get_text(e->standard);
        entry.note.tested = detail::get_text(e->tested);
        out.entries_.push_back(std::move(entry));
    }

    kmip_settings cs = {};
    cs.size = sizeof(cs);
    kmip_error* err = nullptr;
    if (kmip_profile_settings(p, &cs, &err) == KMIP_STATUS_OK) {
        out.settings_ = detail::get_settings(cs);
    } else if (err != nullptr) {
        kmip_error_free(err);
    }

    const std::uint32_t neg = kmip_profile_negotiation(p);
    if (neg != 0u) {
        out.negotiation_ = static_cast<Negotiation>(neg);
    }
    return out;
}

namespace detail {

Profile profile_from_c(const kmip_profile* p) {
    return profile_from_c_impl(p);
}

DetectedProfile detected_from_c(const kmip_detected* d) {
    DetectedProfile out{};
    if (d == nullptr) {
        return out;
    }
    out.product = get_text(kmip_detected_product(d));
    out.version = get_text(kmip_detected_version(d));
    out.vendor_identification = get_text(kmip_detected_vendor_identification(d));
    out.server_name = get_text(kmip_detected_server_name(d));
    out.product_name = get_text(kmip_detected_product_name(d));
    out.server_version = get_text(kmip_detected_server_version(d));
    out.text = get_text(kmip_detected_text(d));

    const std::size_t n = kmip_detected_profile_count(d);
    out.profiles.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (const kmip_profile* p = kmip_detected_profile_at(d, i); p != nullptr) {
            out.profiles.push_back(profile_from_c(p));
        }
    }
    if (const kmip_profile* near = kmip_detected_nearest(d); near != nullptr) {
        out.nearest = profile_from_c(near);
    }
    return out;
}

} // namespace detail

std::vector<Profile> Profile::all() {
    check_abi();
    const std::size_t n = kmip_profile_count();
    std::vector<Profile> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (const kmip_profile* p = kmip_profile_at(i); p != nullptr) {
            out.push_back(detail::profile_from_c(p));
        }
    }
    return out;
}

Profile Profile::find(std::string_view product, std::optional<std::string_view> version) {
    check_abi();
    std::string prod(product);
    std::string ver = version ? std::string(*version) : std::string{};
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_profile_find(prod.c_str(), version ? ver.c_str() : nullptr, &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

void Profile::check(std::string_view product, std::optional<std::string_view> version) {
    check_abi();
    std::string prod(product);
    std::string ver = version ? std::string(*version) : std::string{};
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_profile_check(prod.c_str(), version ? ver.c_str() : nullptr, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

Profile Profile::from_file(std::string_view path, std::optional<std::string_view> version) {
    return load(path, version);
}

Profile Profile::from_string(std::string_view yaml, std::optional<std::string_view> version) {
    return load_text(yaml, version);
}

Profile Profile::load(std::string_view path, std::optional<std::string_view> version) {
    check_abi();
    std::string p(path);
    std::string v = version ? std::string(*version) : std::string{};
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_profile_load_file(p.c_str(), version ? v.c_str() : nullptr, &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

Profile Profile::load_text(std::string_view yaml, std::optional<std::string_view> version) {
    check_abi();
    std::string y(yaml);
    std::string v = version ? std::string(*version) : std::string{};
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_profile_load_text(y.c_str(), version ? v.c_str() : nullptr, &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

void Profile::validate(std::string_view yaml) {
    check_abi();
    std::string y(yaml);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_validate(y.c_str(), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

DetectedProfile Profile::identify(const QueryResponse& answer) {
    check_abi();
    detail::Arena arena;
    kmip_query_response c_res = {};
    c_res.size = sizeof(c_res);
    c_res.operations = arena.u32_list(answer.operations);
    c_res.object_types = arena.u32_list(answer.object_types);
    c_res.vendor_identification = arena.optional_text(answer.vendor_identification);
    c_res.server_information = arena.optional_item(answer.server_information);
    c_res.application_namespaces = arena.texts(answer.application_namespaces);
    c_res.extension_information = arena.items(answer.extension_information);
    c_res.attestation_types = arena.u32_list(answer.attestation_types);
    c_res.rng_parameters = arena.items(answer.rng_parameters);
    c_res.profile_information = arena.items(answer.profile_information);
    c_res.validation_information = arena.items(answer.validation_information);
    c_res.capability_information = arena.items(answer.capability_information);
    c_res.client_registration_methods = arena.u32_list(answer.client_registration_methods);
    c_res.defaults_information = arena.optional_item(answer.defaults_information);
    c_res.protection_storage_masks = arena.u32_list(answer.protection_storage_masks);

    kmip_detected* detected = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_identify(&c_res, &detected, &err);
    if (st != KMIP_STATUS_OK) {
        if (detected != nullptr) {
            kmip_detected_free(detected);
        }
        detail::throw_error(st, err);
    }
    DetectedProfile out = detail::detected_from_c(detected);
    kmip_detected_free(detected);
    return out;
}

} // namespace kmipkit
