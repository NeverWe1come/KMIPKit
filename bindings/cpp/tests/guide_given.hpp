// What docs/cpp.md says a fragment of the guide takes as given. guide_blocks.cpp copies it.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <kmipkit/kmipkit.hpp>

extern kmipkit::Client client;
extern kmipkit::AsyncPool async_pool;
extern kmipkit::Listener listener;
extern kmipkit::Handler handler;
extern kmipkit::ClientOptions opts;
extern kmipkit::CreateRequest req;
extern kmipkit::Attributes attrs;
extern kmipkit::Item managed_object, ticket;
extern kmipkit::Secret raw_key;
extern std::string key, next_key, private_key, public_key, certificate, wrapping_key, hmac_key;
extern std::string share1, share2, share3;
extern std::vector<std::uint8_t> data, plaintext, ciphertext, iv, auth_tag, aad, associated_data;
extern std::vector<std::uint8_t> message, chunk1, chunk2, digest, signature, mac_tag, salt;
extern std::vector<std::uint8_t> csr_der, cert_der, correlation_value, raw_request_bytes;
