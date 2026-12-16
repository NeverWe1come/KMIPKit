#include "kmipkit/agility/store.hpp"

#include <cstddef>
#include <utility>

#include "detail/access.hpp"
#include "detail/call.hpp"
#include "detail/state.hpp"

namespace kmipkit::agility {

using detail::Access;
using detail::c_text;
using detail::call_c;

namespace detail {

namespace {

extern "C" void kmipkit_agility_cpp_change(void* user, const kmip_agility_change* changed) {
    Slot<Change>::tell(user, [&] { return change_of(*changed); });
}

std::shared_ptr<kmip_agility_store> pointer(const std::shared_ptr<StoreState>& state) {
    if (state == nullptr) {
        fail(Status::InvalidArgument, "the store was moved from");
    }
    return state->handle.get();
}

} // namespace

void StoreState::listen(
    const std::shared_ptr<kmip_agility_store>& store, Slot<Change>::Listener listener) {
    slot.set(std::move(listener), [&](std::uintptr_t number) {
        call_c([&](auto error) {
            return kmip_agility_store_on_change(
                store.get(), number != 0 ? kmipkit_agility_cpp_change : nullptr,
                reinterpret_cast<void*>(number), error);
        });
    });
}

void StoreState::close() noexcept {
    if (const auto store = handle.take()) {
        try {
            listen(store, {});
        } catch (...) {
            // From inside its own listener: see GuardState::close.
            slot.silence();
        }
    }
}

Change change_of(const kmip_agility_change& changed) {
    // Only the fields that fit in the library's structure are there.
    const std::size_t size = changed.size;
    Change change{};
    if (fits<const char*>(size, offsetof(kmip_agility_change, policy))) {
        change.policy = text(changed.policy);
    }
    if (fits<std::uint32_t>(size, offsetof(kmip_agility_change, kind))) {
        change.kind = static_cast<Change::Kind>(changed.kind);
    }
    if (fits<const char*>(size, offsetof(kmip_agility_change, message))) {
        change.message = text(changed.message);
    }
    return change;
}

} // namespace detail

Source::Source(kmip_agility_source* source) noexcept
    : source_(source, kmip_agility_source_free) {}

Source Source::folder(std::string_view path) {
    const std::string folder = c_text(path);
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) { return kmip_agility_source_folder(folder.c_str(), &source, error); });
    return Source(source);
}

Source Source::kmip(const Connection& connection, const std::vector<std::string>& names) {
    const detail::CConnection server(connection);
    std::vector<const char*> pointers;
    for (const std::string& name : names) {
        c_text(name);
        pointers.push_back(name.c_str());
    }
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) {
        return kmip_agility_source_kmip(
            server.get(), pointers.data(), pointers.size(), &source, error);
    });
    return Source(source);
}

Source Source::central(const Connection& connection) {
    const detail::CConnection server(connection);
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) { return kmip_agility_source_central(server.get(), &source, error); });
    return Source(source);
}

Store::Store(Source source, const StoreOptions& options) {
    const auto serials = c_text(options.remember_serials);
    const auto keys = detail::c_keys(options.signed_by);
    kmip_agility_store_options given = KMIP_AGILITY_STORE_OPTIONS_INIT;
    given.every_ms = detail::c_millis(options.every, "every");
    given.floor = options.floor ? Access::get(*options.floor) : nullptr;
    given.signed_by = keys.data();
    given.signed_by_count = keys.size();
    given.reconnect_shortest_ms = detail::c_millis(options.reconnect_shortest, "the shortest wait");
    given.reconnect_longest_ms = detail::c_millis(options.reconnect_longest, "the longest wait");
    given.remember_serials = detail::c_str(serials);
    given.when_unavailable = static_cast<std::uint32_t>(options.when_unavailable);
    kmip_agility_store* store = nullptr;
    call_c([&](auto error) {
        return kmip_agility_store_new(Access::take(source), &given, &store, error);
    });
    state_ = std::make_shared<detail::StoreState>(
        detail::Owned<kmip_agility_store, kmip_agility_store_free>(store));
}

Store& Store::operator=(Store&& other) noexcept {
    if (this != &other) {
        // What this one had goes with `gone`, as when it is destroyed.
        Store gone(std::move(*this));
        state_ = std::move(other.state_);
    }
    return *this;
}

Store::~Store() noexcept {
    try {
        if (state_ != nullptr) {
            state_->listen(state_->handle.get(), {});
        }
    } catch (...) {
        // Closed already, or destroyed by its own listener, which its guards would keep.
        state_->slot.silence();
    }
}

void Store::close() noexcept {
    if (state_ != nullptr) {
        state_->close();
    }
}

Guard Store::guard(Mode mode) const {
    const auto store = detail::pointer(state_);
    kmip_agility_guard* guard = nullptr;
    call_c([&](auto error) {
        return kmip_agility_store_guard(
            store.get(), static_cast<std::uint32_t>(mode), &guard, error);
    });
    return Access::guard(std::make_shared<detail::GuardState>(
        detail::Owned<kmip_agility_guard, kmip_agility_guard_free>(guard), state_));
}

std::vector<Stored> Store::policies() const {
    const auto store = detail::pointer(state_);
    kmip_agility_stored* stored = nullptr;
    call_c([&](auto error) { return kmip_agility_store_policies(store.get(), &stored, error); });
    const detail::Owned<kmip_agility_stored, kmip_agility_stored_free> owned(stored);
    std::vector<Stored> policies;
    const std::size_t count = kmip_agility_stored_count(stored);
    for (std::size_t index = 0; index < count; ++index) {
        policies.push_back(Stored{
            Access::policy(kmip_agility_policy_clone(kmip_agility_stored_policy(stored, index))),
            detail::text(kmip_agility_stored_fingerprint(stored, index))});
    }
    return policies;
}

std::vector<Change> Store::refresh() const {
    const auto store = detail::pointer(state_);
    kmip_agility_changes* changes = nullptr;
    call_c([&](auto error) { return kmip_agility_store_refresh(store.get(), &changes, error); });
    const detail::Owned<kmip_agility_changes, kmip_agility_changes_free> owned(changes);
    std::vector<Change> told;
    const std::size_t count = kmip_agility_changes_count(changes);
    for (std::size_t index = 0; index < count; ++index) {
        told.push_back(detail::change_of(*kmip_agility_changes_at(changes, index)));
    }
    return told;
}

void Store::check_with(std::string_view name, const Connection& connection) const {
    const auto store = detail::pointer(state_);
    const std::string named = c_text(name);
    const detail::CConnection kms(connection);
    call_c([&](auto error) {
        return kmip_agility_store_check_with(store.get(), named.c_str(), kms.get(), error);
    });
}

void Store::on_change(std::function<void(const Change&)> listener) {
    const auto store = detail::pointer(state_);
    state_->listen(store, std::move(listener));
}

} // namespace kmipkit::agility
