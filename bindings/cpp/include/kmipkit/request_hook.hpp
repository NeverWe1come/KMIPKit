#pragma once

#include <functional>
#include <string>
#include <utility>
#include <variant>

#include "kmipkit/item.hpp"

namespace kmipkit {

/// What a `RequestHook` says of a request message: send it as it is, refuse it, or send another
/// in its place (docs/request-hook.md).
class Verdict {
public:
    /// Send the message as it is.
    [[nodiscard]] static Verdict send() { return Verdict(std::monostate{}); }

    /// Do not send it: the call throws `RefusedError`, whose message carries `reason`.
    [[nodiscard]] static Verdict refuse(std::string reason) { return Verdict(std::move(reason)); }

    /// Send `message` instead: the same message with fields added. Only its batch items are
    /// taken, and they may only add to what the program wrote; anything else makes the call
    /// throw `RefusedError`.
    [[nodiscard]] static Verdict fill(Item message) { return Verdict(std::move(message)); }

    /// Why it is refused, or `nullptr` if it is not.
    [[nodiscard]] const std::string* reason() const noexcept {
        return std::get_if<std::string>(&said_);
    }
    /// The message to send instead, or `nullptr` if there is none.
    [[nodiscard]] const Item* message() const noexcept { return std::get_if<Item>(&said_); }

private:
    using Said = std::variant<std::monostate, std::string, Item>;

    explicit Verdict(Said said) : said_(std::move(said)) {}

    Said said_;
};

/// A function asked about every request message before it leaves (`ClientOptions::request_hook`,
/// `Client::set_request_hook`): to send it, refuse it, or send it with fields added.
///
/// It is given the message without the credentials of its header. The item is its own: taken by
/// value, it can be changed and given back with `Verdict::fill`; a function that only reads can
/// take a `const Item&`. It is called by the thread that makes the call (with a `Pool`, by
/// several at once) or by the thread of an `AsyncPool`, so it must be quick and must not block,
/// and it cannot use or close the client it was given to. What it throws refuses the request,
/// with what went wrong as the reason: a request the rule could not judge is not sent.
using RequestHook = std::function<Verdict(Item message)>;

} // namespace kmipkit
