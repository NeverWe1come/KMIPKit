#include "kmipkit/batch.hpp"
#include "kmipkit/async_pool.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

Batch::Batch(void* raw_batch, Client* owner_client, const AsyncPool* owner_pool) noexcept
    : handle_(raw_batch), client_(owner_client), async_pool_(owner_pool) {}

Batch::Batch(Batch&& other) noexcept
    : handle_(other.handle_),
      client_(other.client_),
      async_pool_(other.async_pool_),
      extractors_(std::move(other.extractors_)) {
    other.handle_ = nullptr;
    other.client_ = nullptr;
    other.async_pool_ = nullptr;
}

Batch& Batch::operator=(Batch&& other) noexcept {
    if (this != &other) {
        if (handle_ != nullptr) {
            kmip_batch_free(static_cast<kmip_batch*>(handle_));
        }
        handle_ = other.handle_;
        client_ = other.client_;
        async_pool_ = other.async_pool_;
        extractors_ = std::move(other.extractors_);
        other.handle_ = nullptr;
        other.client_ = nullptr;
        other.async_pool_ = nullptr;
    }
    return *this;
}

Batch::~Batch() noexcept {
    if (handle_ != nullptr) {
        kmip_batch_free(static_cast<kmip_batch*>(handle_));
        handle_ = nullptr;
    }
}

Batch& Batch::error_continuation(spec::BatchErrorContinuationOption option) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_error_continuation(
        static_cast<kmip_batch*>(handle_), spec::to_raw(option), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::asynchronous(bool value) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_asynchronous(static_cast<kmip_batch*>(handle_), value ? 1u : 2u, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::call_options(const CallOptions& call) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_call(static_cast<kmip_batch*>(handle_), arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

std::size_t Batch::add_c(std::uint32_t op, const void* c_request, Extractor extractor) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    std::size_t receipt = 0;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_add(static_cast<kmip_batch*>(handle_), op, c_request, &receipt, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    if (extractors_.size() <= receipt) {
        extractors_.resize(receipt + 1);
    }
    extractors_[receipt] = std::move(extractor);
    return receipt;
}

BatchResults Batch::materialize_c(
    const void* c_results_raw, const std::vector<Extractor>& extractors) {
    const auto* c_results = static_cast<const kmip_batch_results*>(c_results_raw);
    BatchResults out{};
    if (c_results == nullptr) {
        return out;
    }
    out.raw_ttlv_ = detail::get_bytes(kmip_batch_results_raw(c_results, KMIP_ENCODING_TTLV));
    out.raw_json_ = detail::get_bytes(kmip_batch_results_raw(c_results, KMIP_ENCODING_JSON));
    out.raw_xml_ = detail::get_bytes(kmip_batch_results_raw(c_results, KMIP_ENCODING_XML));

    const std::size_t n = kmip_batch_results_count(c_results);
    out.items_.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (i < extractors.size() && extractors[i]) {
            try {
                out.items_.emplace_back(extractors[i](c_results, i));
            } catch (...) {
                out.items_.emplace_back(std::current_exception());
            }
        } else {
            out.items_.emplace_back(std::make_exception_ptr(
                LibraryError(ErrorKind::Internal, "missing extractor for batch item")));
        }
    }
    return out;
}

BatchResults Batch::send() {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    if (client_ == nullptr) {
        throw LibraryError(
            ErrorKind::InvalidArgument,
            "this Batch belongs to an AsyncPool; call send_async() instead");
    }
    std::lock_guard<std::mutex> lock(*client_->mutex_);
    if (!client_->is_open()) {
        throw LibraryError(ErrorKind::InvalidArgument, "Client is closed");
    }
    auto* batch_ptr = static_cast<kmip_batch*>(handle_);
    handle_ = nullptr;
    auto extractors = std::move(extractors_);
    kmip_batch_results* results = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_send(batch_ptr, &results, &err);
    if (st != KMIP_STATUS_OK) {
        if (results != nullptr) {
            kmip_batch_results_free(results);
        }
        detail::throw_error(st, err);
    }
    BatchResults materialized = materialize_c(results, extractors);
    kmip_batch_results_free(results);
    return materialized;
}

std::future<BatchResults> Batch::send_async(std::stop_token stop) {
    if (handle_ == nullptr) {
        throw LibraryError(ErrorKind::InvalidArgument, "Batch has already been sent or closed");
    }
    if (async_pool_ == nullptr) {
        throw LibraryError(
            ErrorKind::InvalidArgument,
            "this Batch belongs to a synchronous Client; call send() instead");
    }
    void* raw = handle_;
    handle_ = nullptr;
    return async_pool_->send_batch_c(raw, std::move(extractors_), std::move(stop));
}

} // namespace kmipkit
