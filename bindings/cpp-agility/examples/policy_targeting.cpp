// Which policies each program is given: the central server's clients.yaml, by the Common Name of
// each program's certificate. A policy given to the program reaches it (Put), and one no longer
// given is taken away (Notify, then the program reads its set again).
//
// The variables are those of central.cpp; the folder of the server is one of the example's own.

#include "common.hpp"

using namespace kmipkit;

/// A second policy, besides the sample.
static constexpr std::string_view kOrders = R"(format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
)";

// [assign]
/// The assignments: the programs whose Common Name starts with `pay-` are given `pay`; every other
/// program, `others`. The first line that matches decides.
static void assign(
    const std::string& folder, const std::string& pay, const std::string& others) {
    examples::write_policy(
        folder,
        "format: 1\nclients:\n"
        "  - cn: pay-*\n    policies: [" + pay + "]\n"
        "  - cn: \"*\"\n    policies: [" + others + "]\n",
        "clients.yaml");
}
// [/assign]

static void given(const agility::Guard& guard) {
    std::string names;
    for (const auto& policy : guard.policies()) {
        names += (names.empty() ? "" : ", ") + examples::escaped(policy.name());
    }
    std::cout << "given: [" << names << "]\n";
}

static void told(const agility::Change& change) {
    std::cout << "the store: " << examples::escaped(change.policy) << ' '
              << examples::change_name(change.kind) << ": " << examples::escaped(change.message)
              << '\n';
}

static int example(const std::string& folder) {
    using Kind = agility::Change::Kind;
    examples::write_policy(folder, examples::sample());
    examples::write_policy(folder, kOrders, "orders.yaml");
    assign(folder, "payments, orders", "payments");
    // [targeting]
    // The program: its certificate is that of KMIP_CERT, whose Common Name does not start with
    // pay-: it is given payments only.
    examples::Changes changes;
    const auto central = examples::central(folder);
    agility::Store store(examples::source(central));
    const auto guard = store.guard(agility::Mode::Enforce);
    store.on_change([&changes](const agility::Change& change) { changes.add(change); });
    given(guard);
    examples::wait_listening(central);

    // Every program is given orders too: the server sends it.
    assign(folder, "payments, orders", "payments, orders");
    told(changes.expect(Kind::Applied));
    given(guard);

    // And then no longer: the server tells the program, which reads its set again, and stops
    // applying it.
    assign(folder, "payments, orders", "payments");
    told(changes.expect(Kind::Withdrawn));
    given(guard);
    // [/targeting]
    return 0;
}

int main() {
    return examples::run([] { return examples::in_folder("targeting", example); });
}
