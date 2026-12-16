// Whether a KMS can make the keys of a policy, before the policy is published: asked by the
// program of its own KMS, and by a central server of the KMSs each program registered. The KMS is
// sent a Query and nothing else, and no program applies the policy.
//
// The folder is the first argument, and the variables are those of central.cpp.

#include <algorithm>
#include <chrono>
#include <thread>
#include <vector>

#include "common.hpp"

using namespace kmipkit;
using namespace std::chrono_literals;

/// The policy its author thinks of publishing.
static constexpr const char* kNext = R"(format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
)";

/// A connection to `host`, with the certificates of the environment.
static agility::Connection connection(const std::string& host, std::uint16_t port) {
    return {
        .host = host,
        .port = port,
        .ca_file = examples::required("KMIP_CA"),
        .certificate_file = examples::required("KMIP_CERT"),
        .key_file = examples::required("KMIP_KEY"),
    };
}

static void show(const char* indent, const agility::KmsReport& report) {
    for (const auto& recipe : report.recipes) {
        std::cout << indent << examples::escaped(recipe.recipe) << ": " << to_string(recipe.can)
                  << ", " << examples::escaped(recipe.why) << '\n';
    }
}

static bool checked(const std::vector<agility::CheckAnswer>& answers) {
    return std::any_of(answers.begin(), answers.end(), [](const auto& answer) {
        return answer.outcome.state == agility::CheckOutcome::State::Checked;
    });
}

static int ask(
    const agility::CentralServer& central, const agility::Store& store,
    const agility::Connection& kms) {
    // [ask]
    // The program says which of its KMSs may be checked: here two names for one KMS.
    store.check_with("main", kms);
    store.check_with("backup", kms);
    const auto guard = store.guard(agility::Mode::Enforce);

    // The server asks every program, for 10 seconds at most. Just started, the program may not
    // listen yet: asked again, for 10 seconds.
    const auto until = std::chrono::steady_clock::now() + 10s;
    auto answers = central.check(kNext, "*", 10s);
    while (!checked(answers) && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(100ms);
        answers = central.check(kNext, "*", 10s);
    }
    for (const auto& answer : answers) {
        std::cout << examples::escaped(answer.cn) << ": " << to_string(answer.outcome.state)
                  << '\n';
        for (const auto& kms_check : answer.outcome.connections) {
            std::cout << "  " << examples::escaped(kms_check.name) << ": ";
            if (!kms_check.report) {
                std::cout << "not checked: " << examples::escaped(*kms_check.error) << '\n';
                continue;
            }
            const auto version = kms_check.report->version;
            std::cout << "KMIP " << (version ? to_string(*version) : "not known") << '\n';
            show("    ", *kms_check.report);
        }
    }
    // [/ask]
    if (!checked(answers)) {
        std::cerr << "error: the program does not listen to the server\n";
        return 1;
    }
    return 0;
}

static int example(const std::string& folder) {
    // [alone]
    auto client = Client::connect(examples::options());
    const auto policy = agility::Policy::from_yaml(kNext);
    show("", policy.check(client));
    // [/alone]

    const auto kms =
        connection(examples::variable("KMIP_HOST").value_or("localhost"), examples::port(0));
    const auto central = agility::CentralServer::start({
        .folder = folder,
        .certificate_file = examples::required("CENTRAL_CERT"),
        .key_file = examples::required("CENTRAL_KEY"),
        .ca_file = examples::required("KMIP_CA"),
        .address = "127.0.0.1:0",
    });
    const agility::Store store(agility::Source::central(connection("localhost", central.port())));
    return ask(central, store, kms);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <the server's folder>\n";
        return 2;
    }
    return examples::run([&] { return example(argv[1]); });
}
