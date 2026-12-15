#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

#include "kmipkit/batch.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/options.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/shortcuts.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Asynchronous KMIP connection pool backed by `kmip_async_pool`.
///
/// Operations return `std::future<Response>` and accept an optional `std::stop_token`
/// that is looked at before the request is sent: a request already sent is not cancelled.
class AsyncPool {
public:
    AsyncPool(const AsyncPool&) = delete;
    AsyncPool& operator=(const AsyncPool&) = delete;
    AsyncPool(AsyncPool&& other) noexcept;
    AsyncPool& operator=(AsyncPool&& other) noexcept;
    ~AsyncPool() noexcept;

    /// Opens an asynchronous pool of up to `size` connections using `options`.
    [[nodiscard]] static AsyncPool open(const ClientOptions& options, std::size_t size);

    /// Waits until every request given has been answered, then closes the connections and
    /// stops the library's thread. A request sent meanwhile fails. Closing twice does
    /// nothing; the second waits for the first. Throws `LibraryError` if called from a
    /// function the library calls (its trace), where it would wait for itself.
    void close();

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] Version version() const;
    [[nodiscard]] std::size_t size() const noexcept;
    [[nodiscard]] std::size_t idle() const noexcept;
    [[nodiscard]] std::size_t in_flight() const noexcept;

    /// Queries the server asynchronously and identifies its compatibility profile.
    [[nodiscard]] std::future<DetectedProfile> detect_profile(std::stop_token stop = {}) const;

    /// Retires an object asynchronously (revokes if active, then destroys).
    [[nodiscard]] std::future<DestroyResponse> retire(
        std::string_view unique_identifier,
        std::optional<Item> revocation_reason = std::nullopt,
        std::optional<spec::State> known_state = std::nullopt,
        std::stop_token stop = {}) const;

    /// Starts a new `Batch` to be sent asynchronously through this pool (`batch.send_async()`).
    [[nodiscard]] Batch batch() const;

    // ---- Generic operation entry points ----

    template <typename Request>
    [[nodiscard]] std::future<typename OperationTraits<Request>::response_type> send(
        const Request& request,
        const CallOptions& call = {},
        std::stop_token stop = {});

    template <typename Request>
    [[nodiscard]] std::future<Item> send_raw(
        const Request& request,
        const CallOptions& call = {},
        std::stop_token stop = {});

    template <typename Request>
    void validate_request(const Request& request, const CallOptions& call = {}) const;

    template <typename Request>
    [[nodiscard]] std::string preview_request(
        const Request& request, const CallOptions& call = {}) const;

    // ---- Generated typed async operation methods (all 66 KMIP operations) ----

#include "kmipkit/generated/async_pool_ops.inc"

    // ---- 24 fluent async shortcuts ----

    [[nodiscard]] CreateCall<std::future<CreateResponse>> create(spec::ObjectType object_type);
    [[nodiscard]] CreateCall<std::future<CreateResponse>> create_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::int32_t length_bits);
    [[nodiscard]] CreateCall<std::future<CreateResponse>> create_aes_key(std::int32_t length_bits);
    [[nodiscard]] CreateKeyPairCall<std::future<CreateKeyPairResponse>> create_key_pair(
        spec::CryptographicAlgorithm algorithm, std::int32_t length_bits);
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_object(Item object);
    [[nodiscard]] LocateCall<std::future<LocateResponse>> locate();
    [[nodiscard]] GetCall<std::future<GetResponse>> get(std::string_view id);
    [[nodiscard]] GetCall<std::future<GetResponse>> get(Id id);
    [[nodiscard]] GetAttributesCall<std::future<GetAttributesResponse>> get_attributes(
        std::string_view id);
    [[nodiscard]] GetAttributesCall<std::future<GetAttributesResponse>> get_attributes(Id id);
    [[nodiscard]] OperationCall<ActivateRequest, std::future<ActivateResponse>> activate(
        std::string_view id);
    [[nodiscard]] OperationCall<ActivateRequest, std::future<ActivateResponse>> activate(Id id);
    [[nodiscard]] RevokeCall<std::future<RevokeResponse>> revoke(std::string_view id, Item reason);
    [[nodiscard]] RevokeCall<std::future<RevokeResponse>> revoke(Id id, Item reason);
    [[nodiscard]] OperationCall<DestroyRequest, std::future<DestroyResponse>> destroy(
        std::string_view id);
    [[nodiscard]] OperationCall<DestroyRequest, std::future<DestroyResponse>> destroy(Id id);
    [[nodiscard]] OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>>
    add_attribute(std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>>
    add_attribute(Id id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>>
    set_attribute(std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>>
    set_attribute(Id id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<std::future<ModifyAttributeResponse>> modify_attribute(
        std::string_view id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<std::future<ModifyAttributeResponse>> modify_attribute(
        Id id, Item attribute);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(std::string_view id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(Id id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(std::string_view id, Item attribute_reference);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(Id id, Item attribute_reference);
    [[nodiscard]] ReKeyCall<std::future<ReKeyResponse>> re_key(std::string_view id);
    [[nodiscard]] ReKeyCall<std::future<ReKeyResponse>> re_key(Id id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>>
    re_key_key_pair(std::string_view private_key_id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>>
    re_key_key_pair(Id private_key_id);
    [[nodiscard]] CertifyCall<std::future<CertifyResponse>> certify(std::string_view id);
    [[nodiscard]] CertifyCall<std::future<CertifyResponse>> certify(Id id);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        std::string_view id, OperationData data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(Id id, OperationData data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        std::string_view id, OperationData data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(Id id, OperationData data);
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);

private:
    friend class Batch;

    explicit AsyncPool(std::shared_ptr<detail::AsyncPoolState> state) noexcept;

    void submit_c(
        std::uint32_t op,
        const void* c_request,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(const void* raw_response)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    template <typename Response, typename Parser>
    std::future<Response> send_c(
        std::uint32_t op,
        const void* c_request,
        const CallOptions& call,
        std::stop_token stop,
        Parser parser) const {
        auto promise = std::make_shared<std::promise<Response>>();
        auto future = promise->get_future();
        submit_c(
            op,
            c_request,
            call,
            std::move(stop),
            [promise, parser = std::move(parser)](const void* raw) {
                try {
                    promise->set_value(parser(raw));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            },
            [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); });
        return future;
    }

    std::future<Item> send_raw_c(
        std::uint32_t op,
        const void* c_request,
        const CallOptions& call,
        std::stop_token stop) const;

    void validate_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;
    std::string preview_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;

    std::shared_ptr<detail::AsyncPoolState> state_;
};

} // namespace kmipkit
