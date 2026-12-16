#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "detail/call.hpp"
#include "kmipkit/agility/guard.hpp"
#include "kmipkit/agility/store.hpp"

namespace kmipkit::agility::detail {

/// An object of the library that can be closed while calls use it: each holds it, and the last
/// to let go frees it.
template <typename T>
class Handle {
public:
    Handle(std::shared_ptr<T> pointer, const char* what) noexcept
        : pointer_(std::move(pointer)), what_(what) {}

    [[nodiscard]] std::shared_ptr<T> get() const {
        const std::lock_guard lock(mutex_);
        if (pointer_ == nullptr) {
            fail(Status::InvalidArgument, std::string("the ") + what_ + " is closed");
        }
        return pointer_;
    }

    /// Closes it: what it held, or null.
    std::shared_ptr<T> take() noexcept {
        const std::lock_guard lock(mutex_);
        return std::exchange(pointer_, nullptr);
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<T> pointer_;
    const char* what_;
};

/// The listener of a guard or a store. The library is given its number, not its address: a call
/// that comes late finds no listener, instead of freed memory.
template <typename Event>
class Slot {
public:
    using Listener = std::function<void(const Event&)>;

    Slot() = default;
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;
    ~Slot() noexcept { forget(number_); }

    /// Puts `listener`, whose number `call` gives to the library (0: none).
    template <typename Call>
    void set(Listener listener, Call&& call) {
        // One change at a time: the number the library has is the one kept. Not from inside the
        // listener, which the library refuses: another thread's change may be waiting for it.
        std::unique_lock changing(changing_, std::defer_lock);
        if (std::find(calling().begin(), calling().end(), this) == calling().end()) {
            changing.lock();
        }
        const std::uintptr_t number = listener ? remember(std::move(listener)) : 0;
        try {
            call(number);
        } catch (...) {
            forget(number);
            throw;
        }
        forget(std::exchange(number_, number));
    }

    /// From now on, no listener put so far is called. For inside the listener, where `set` is
    /// refused; another thread may still be in it.
    void silence() noexcept {
        All& every = all();
        for (;;) {
            // Destroyed without the lock: it may hold a guard.
            std::shared_ptr<const Entry> entry;
            const std::lock_guard lock(every.mutex);
            const auto found = std::find_if(
                every.entries.begin(), every.entries.end(),
                [this](const auto& each) { return each.second->slot == this; });
            if (found == every.entries.end()) {
                return;
            }
            entry = std::move(found->second);
            every.entries.erase(found);
        }
    }

    /// Calls the listener `number` with what `event` makes. Nothing may cross into the library.
    template <typename Make>
    static void tell(void* number, Make&& event) noexcept {
        try {
            std::shared_ptr<const Entry> entry;
            {
                All& every = all();
                const std::lock_guard lock(every.mutex);
                const auto found = every.entries.find(reinterpret_cast<std::uintptr_t>(number));
                if (found == every.entries.end()) {
                    return;
                }
                entry = found->second;
            }
            const Inside inside(entry->slot);
            entry->listener(event());
        } catch (...) {
            // What a listener throws is ignored, as its documentation says.
        }
    }

private:
    struct Entry {
        const Slot* slot;
        Listener listener;
    };
    struct All {
        std::mutex mutex;
        std::unordered_map<std::uintptr_t, std::shared_ptr<const Entry>> entries;
        std::uintptr_t last{0};
    };
    struct Inside {
        explicit Inside(const Slot* slot) { calling().push_back(slot); }
        Inside(const Inside&) = delete;
        Inside& operator=(const Inside&) = delete;
        ~Inside() noexcept { calling().pop_back(); }
    };

    /// Never destroyed: a thread of the library may call while the program ends.
    static All& all() {
        static All* const every = new All;
        return *every;
    }

    /// The slots whose listener this thread is in.
    static std::vector<const Slot*>& calling() noexcept {
        thread_local std::vector<const Slot*> slots;
        return slots;
    }

    std::uintptr_t remember(Listener listener) {
        auto entry = std::make_shared<const Entry>(Entry{this, std::move(listener)});
        All& every = all();
        const std::lock_guard lock(every.mutex);
        const std::uintptr_t number = ++every.last;
        every.entries.emplace(number, std::move(entry));
        return number;
    }

    static void forget(std::uintptr_t number) noexcept {
        if (number == 0) {
            return;
        }
        // Destroyed without the lock: it may hold a guard.
        std::shared_ptr<const Entry> entry;
        All& every = all();
        const std::lock_guard lock(every.mutex);
        if (const auto found = every.entries.find(number); found != every.entries.end()) {
            entry = std::move(found->second);
            every.entries.erase(found);
        }
    }

    std::mutex changing_;
    std::uintptr_t number_{0};
};

struct StoreState {
    explicit StoreState(Owned<kmip_agility_store, kmip_agility_store_free> store)
        : handle(std::move(store), "store") {}
    ~StoreState() noexcept { close(); }

    void listen(const std::shared_ptr<kmip_agility_store>& store, Slot<Change>::Listener listener);
    void close() noexcept;

    Handle<kmip_agility_store> handle;
    Slot<Change> slot;
};

struct GuardState {
    /// `store` is the one it follows, or null, kept as long as it is.
    GuardState(
        Owned<kmip_agility_guard, kmip_agility_guard_free> guard, std::shared_ptr<StoreState> store)
        : handle(
              std::shared_ptr<kmip_agility_guard>(
                  guard.release(),
                  [store = std::move(store)](kmip_agility_guard* held) {
                      kmip_agility_guard_free(held);
                  }),
              "guard") {}
    ~GuardState() noexcept { close(); }

    void listen(const std::shared_ptr<kmip_agility_guard>& guard, Slot<Finding>::Listener listener);
    void close() noexcept;

    Handle<kmip_agility_guard> handle;
    Slot<Finding> slot;
};

/// The verdict of the guard's: sent as written only when it says so, filled with `message`; any
/// other is refused, one this package does not know too.
Verdict verdict_of(std::uint32_t verdict, const char* reason, std::span<const std::uint8_t> message);

/// Whether a key request of `kind` is of a key, not of a pair; any other kind throws.
bool is_key(std::uint32_t kind);

Finding finding_of(const kmip_agility_finding& found);
Change change_of(const kmip_agility_change& changed);

/// The attributes of a list in TTLV; empty for none.
std::vector<Item> items_of(const std::uint8_t* data, std::size_t len);

} // namespace kmipkit::agility::detail
