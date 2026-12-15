#include "kmipkit/item.hpp"
#include "kmipkit/errors.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <chrono>
#include <stdexcept>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace {

const std::vector<Item> kEmptyChildren{};

} // namespace

Item::Item(const Item&) = default;
Item::Item(Item&&) noexcept = default;
Item& Item::operator=(Item&&) noexcept = default;
Item::~Item() noexcept = default;

Item& Item::operator=(const Item& other) {
    if (this != &other) {
        Item copy(other);
        *this = std::move(copy);
    }
    return *this;
}

Item Item::structure(Tag tag, std::vector<Item> children) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Structure;
    it.value_ = std::move(children);
    return it;
}

Item Item::integer(Tag tag, std::int32_t value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Integer;
    it.value_ = value;
    return it;
}

Item Item::long_integer(Tag tag, std::int64_t value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::LongInteger;
    it.value_ = value;
    return it;
}

Item Item::big_integer(Tag tag, std::span<const std::uint8_t> bytes) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::BigInteger;
    it.value_ = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
    return it;
}

Item Item::enumeration(Tag tag, std::uint32_t value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Enumeration;
    it.value_ = value;
    return it;
}

Item Item::mask(Tag tag, std::uint32_t value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Integer;
    it.value_ = static_cast<std::int32_t>(value);
    return it;
}

Item Item::boolean(Tag tag, bool value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Boolean;
    it.value_ = value;
    return it;
}

Item Item::text(Tag tag, std::string value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::TextString;
    it.value_ = std::move(value);
    return it;
}

Item Item::bytes(Tag tag, std::span<const std::uint8_t> value) {
    return bytes(tag, std::vector<std::uint8_t>(value.begin(), value.end()));
}

Item Item::bytes(Tag tag, std::vector<std::uint8_t> value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::ByteString;
    it.value_ = std::move(value);
    return it;
}

Item Item::bytes(Tag tag, const Secret& value) {
    return bytes(tag, value.span());
}

Item Item::date_time(Tag tag, std::int64_t unix_seconds) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::DateTime;
    it.value_ = unix_seconds;
    return it;
}

Item Item::date_time(Tag tag, std::chrono::system_clock::time_point tp) {
    const auto secs =
        std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
    return date_time(tag, static_cast<std::int64_t>(secs));
}

Item Item::date_time_extended(Tag tag, std::int64_t unix_microseconds) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::DateTimeExtended;
    it.value_ = unix_microseconds;
    return it;
}

Item Item::interval(Tag tag, std::uint32_t seconds) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = ItemType::Interval;
    it.value_ = seconds;
    return it;
}

Item& Item::add(Item child) {
    if (empty_ || type_ != ItemType::Structure) {
        throw LibraryError(
            ErrorKind::InvalidArgument, "cannot add a child to a non-structure Item");
    }
    std::get<std::vector<Item>>(value_).push_back(std::move(child));
    return *this;
}

const std::vector<Item>& Item::children() const noexcept {
    if (const auto* list = std::get_if<std::vector<Item>>(&value_)) {
        return *list;
    }
    return kEmptyChildren;
}

std::vector<Item>& Item::children() noexcept {
    return std::get<std::vector<Item>>(value_);
}

std::size_t Item::count() const noexcept {
    return children().size();
}

const Item& Item::at(std::size_t index) const {
    return children().at(index);
}

const Item* Item::child(Tag tag) const noexcept {
    for (const auto& c : children()) {
        if (c.tag_ == tag) {
            return &c;
        }
    }
    return nullptr;
}

const Item* Item::find(Tag tag) const noexcept {
    if (!empty_ && tag_ == tag) {
        return this;
    }
    for (const auto& c : children()) {
        if (const Item* found = c.find(tag)) {
            return found;
        }
    }
    return nullptr;
}

std::vector<const Item*> Item::children_with(Tag tag) const {
    std::vector<const Item*> out;
    for (const auto& c : children()) {
        if (c.tag_ == tag) {
            out.push_back(&c);
        }
    }
    return out;
}

std::optional<std::int32_t> Item::as_integer() const noexcept {
    if (type_ == ItemType::Integer) {
        if (const auto* v = std::get_if<std::int32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::int64_t> Item::as_long_integer() const noexcept {
    if (type_ == ItemType::LongInteger) {
        if (const auto* v = std::get_if<std::int64_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_enumeration() const noexcept {
    if (type_ == ItemType::Enumeration) {
        if (const auto* v = std::get_if<std::uint32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_mask() const noexcept {
    if (type_ == ItemType::Integer) {
        if (const auto* v = std::get_if<std::int32_t>(&value_)) {
            return static_cast<std::uint32_t>(*v);
        }
    }
    return std::nullopt;
}

std::optional<bool> Item::as_boolean() const noexcept {
    if (type_ == ItemType::Boolean) {
        if (const auto* v = std::get_if<bool>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::string_view> Item::as_text() const noexcept {
    if (type_ == ItemType::TextString) {
        if (const auto* v = std::get_if<std::string>(&value_)) {
            return std::string_view(*v);
        }
    }
    return std::nullopt;
}

std::optional<std::span<const std::uint8_t>> Item::as_bytes() const noexcept {
    if (type_ == ItemType::ByteString || type_ == ItemType::BigInteger) {
        if (const auto* v = std::get_if<std::vector<std::uint8_t>>(&value_)) {
            return std::span<const std::uint8_t>(*v);
        }
    }
    return std::nullopt;
}

std::optional<std::int64_t> Item::as_date_time() const noexcept {
    if (type_ == ItemType::DateTime || type_ == ItemType::DateTimeExtended) {
        if (const auto* v = std::get_if<std::int64_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_interval() const noexcept {
    if (type_ == ItemType::Interval) {
        if (const auto* v = std::get_if<std::uint32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<ProtocolVersion> Item::as_protocol_version() const noexcept {
    if (type_ != ItemType::Structure) {
        return std::nullopt;
    }
    const Item* maj = child(Tag::ProtocolVersionMajor);
    const Item* min = child(Tag::ProtocolVersionMinor);
    if (maj == nullptr || min == nullptr) {
        return std::nullopt;
    }
    auto maj_v = maj->as_integer();
    auto min_v = min->as_integer();
    if (!maj_v || !min_v) {
        return std::nullopt;
    }
    return ProtocolVersion{*maj_v, *min_v};
}

std::string Item::describe() const {
    if (empty_) {
        return {};
    }
    kmip_item* native = detail::to_c_item(*this);
    if (native == nullptr) {
        return {};
    }
    char* desc = kmip_item_describe(native);
    kmip_item_free(native);
    if (desc == nullptr) {
        return {};
    }
    std::string out(desc);
    kmip_string_free(desc);
    return out;
}

std::vector<std::uint8_t> Item::encode(Encoding encoding, const Naming* naming) const {
    if (empty_) {
        throw LibraryError(ErrorKind::InvalidArgument, "cannot encode an empty Item");
    }
    detail::Arena arena;
    const kmip_item* native = arena.item(*this);
    kmip_buffer buf = {};
    buf.size = sizeof(buf);
    kmip_error* err = nullptr;
    const kmip_status st = naming != nullptr
        ? kmip_item_encode_naming(
              native, static_cast<std::uint32_t>(encoding), arena.naming(*naming), &buf, &err)
        : kmip_item_encode(native, static_cast<std::uint32_t>(encoding), &buf, &err);
    if (st != KMIP_STATUS_OK) {
        kmip_buffer_free(&buf);
        detail::throw_error(st, err);
    }
    std::vector<std::uint8_t> out;
    if (buf.data != nullptr && buf.len > 0) {
        out.assign(buf.data, buf.data + buf.len);
    }
    kmip_buffer_free(&buf);
    return out;
}

Item Item::decode(Encoding encoding, std::span<const std::uint8_t> bytes, const Naming* naming) {
    detail::Arena arena;
    kmip_item* out_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = naming != nullptr
        ? kmip_item_decode_naming(
              static_cast<std::uint32_t>(encoding),
              bytes.data(),
              bytes.size(),
              arena.naming(*naming),
              &out_item,
              &err)
        : kmip_item_decode(
              static_cast<std::uint32_t>(encoding), bytes.data(), bytes.size(), &out_item, &err);
    if (st != KMIP_STATUS_OK) {
        if (out_item != nullptr) {
            kmip_item_free(out_item);
        }
        detail::throw_error(st, err);
    }
    Item result = detail::get_item(out_item);
    kmip_item_free(out_item);
    return result;
}

Item Item::decode(Encoding encoding, std::string_view text, const Naming* naming) {
    return decode(
        encoding,
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(text.data()), text.size()),
        naming);
}

void Item::wipe() noexcept {
    if (auto* b = std::get_if<std::vector<std::uint8_t>>(&value_)) {
        if (!b->empty()) {
            secure_zero(b->data(), b->size());
            b->clear();
        }
    } else if (auto* s = std::get_if<std::string>(&value_)) {
        if (!s->empty()) {
            secure_zero(s->data(), s->size());
            s->clear();
        }
    } else if (auto* list = std::get_if<std::vector<Item>>(&value_)) {
        for (auto& child : *list) {
            child.wipe();
        }
    }
}

void ResponseInfo::wipe() noexcept {
    if (!raw_ttlv.empty()) {
        secure_zero(raw_ttlv.data(), raw_ttlv.size());
        raw_ttlv.clear();
    }
    if (!raw_json.empty()) {
        secure_zero(raw_json.data(), raw_json.size());
        raw_json.clear();
    }
    if (!raw_xml.empty()) {
        secure_zero(raw_xml.data(), raw_xml.size());
        raw_xml.clear();
    }
    for (auto& ext : extensions) {
        ext.wipe();
    }
    for (auto& attr : unread_attributes) {
        attr.wipe();
    }
}

namespace detail {

Item get_item(const kmip_item* item) {
    if (item == nullptr) {
        return {};
    }
    const Tag tag = spec::tag_from_raw(kmip_item_tag(item));
    const auto type = static_cast<ItemType>(kmip_item_type(item));
    switch (type) {
    case ItemType::Structure: {
        const std::size_t n = kmip_item_count(item);
        std::vector<Item> kids;
        kids.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            kids.push_back(get_item(kmip_item_at(item, i)));
        }
        return Item::structure(tag, std::move(kids));
    }
    case ItemType::Integer: {
        std::int32_t v = 0;
        kmip_item_get_integer(item, &v);
        return Item::integer(tag, v);
    }
    case ItemType::LongInteger: {
        std::int64_t v = 0;
        kmip_item_get_long_integer(item, &v);
        return Item::long_integer(tag, v);
    }
    case ItemType::BigInteger: {
        const kmip_bytes b = kmip_item_get_bytes(item);
        return Item::big_integer(tag, std::span<const std::uint8_t>(b.data, b.len));
    }
    case ItemType::Enumeration: {
        std::uint32_t v = 0;
        kmip_item_get_enumeration(item, &v);
        return Item::enumeration(tag, v);
    }
    case ItemType::Boolean: {
        bool v = false;
        kmip_item_get_boolean(item, &v);
        return Item::boolean(tag, v);
    }
    case ItemType::TextString: {
        const kmip_bytes b = kmip_item_get_text(item);
        return Item::text(
            tag,
            b.data != nullptr
                ? std::string(reinterpret_cast<const char*>(b.data), b.len)
                : std::string{});
    }
    case ItemType::ByteString: {
        const kmip_bytes b = kmip_item_get_bytes(item);
        return Item::bytes(tag, get_bytes(b));
    }
    case ItemType::DateTime: {
        std::int64_t v = 0;
        kmip_item_get_date_time(item, &v);
        return Item::date_time(tag, v);
    }
    case ItemType::DateTimeExtended: {
        std::int64_t v = 0;
        kmip_item_get_date_time(item, &v);
        return Item::date_time_extended(tag, v);
    }
    case ItemType::Interval: {
        std::uint32_t v = 0;
        kmip_item_get_interval(item, &v);
        return Item::interval(tag, v);
    }
    }
    return {};
}

std::optional<Item> get_optional_item(const kmip_item* item) {
    if (item == nullptr) {
        return std::nullopt;
    }
    return get_item(item);
}

std::vector<Item> get_items(kmip_item_list list) {
    std::vector<Item> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_item(list.items[i]));
    }
    return out;
}

kmip_item* to_c_item(const Item& item) {
    if (item.empty()) {
        return nullptr;
    }
    const std::uint32_t tag = spec::to_raw(item.tag());
    switch (item.type()) {
    case ItemType::Structure: {
        kmip_item* s = kmip_item_structure(tag);
        for (const auto& child : item.children()) {
            kmip_item* c = to_c_item(child);
            if (c != nullptr) {
                kmip_item_add(s, c);
            }
        }
        return s;
    }
    case ItemType::Integer:
        return kmip_item_integer(tag, item.as_integer().value_or(0));
    case ItemType::LongInteger:
        return kmip_item_long_integer(tag, item.as_long_integer().value_or(0));
    case ItemType::BigInteger: {
        auto b = item.as_bytes().value_or(std::span<const std::uint8_t>{});
        return kmip_item_big_integer(tag, b.data(), b.size());
    }
    case ItemType::Enumeration:
        return kmip_item_enumeration(tag, item.as_enumeration().value_or(0u));
    case ItemType::Boolean:
        return kmip_item_boolean(tag, item.as_boolean().value_or(false));
    case ItemType::TextString: {
        std::string txt(item.as_text().value_or(std::string_view{}));
        return kmip_item_text(tag, txt.c_str());
    }
    case ItemType::ByteString: {
        auto b = item.as_bytes().value_or(std::span<const std::uint8_t>{});
        return kmip_item_bytes(tag, b.data(), b.size());
    }
    case ItemType::DateTime:
        return kmip_item_date_time(tag, item.as_date_time().value_or(0));
    case ItemType::DateTimeExtended:
        return kmip_item_date_time_extended(tag, item.as_date_time().value_or(0));
    case ItemType::Interval:
        return kmip_item_interval(tag, item.as_interval().value_or(0u));
    }
    return nullptr;
}

ResponseInfo get_response_info(
    kmip_bytes raw_ttlv,
    kmip_bytes raw_json,
    kmip_bytes raw_xml,
    kmip_item_list extensions,
    kmip_item_list unread_attributes) {
    ResponseInfo info{};
    info.raw_ttlv = get_bytes(raw_ttlv);
    info.raw_json = get_bytes(raw_json);
    info.raw_xml = get_bytes(raw_xml);
    info.extensions = get_items(extensions);
    info.unread_attributes = get_items(unread_attributes);
    return info;
}

const kmip_item* Arena::item(const Item& value) {
    kmip_item* c = to_c_item(value);
    adopt(c);
    return c;
}

const kmip_item* Arena::optional_item(const std::optional<Item>& value) {
    if (!value.has_value()) {
        return nullptr;
    }
    return item(*value);
}

kmip_item_list Arena::items(const std::vector<Item>& values) {
    kmip_item_list out{};
    if (values.empty()) {
        return out;
    }
    auto** arr = alloc_array<const kmip_item*>(values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        arr[i] = item(values[i]);
    }
    out.items = arr;
    out.count = values.size();
    return out;
}

} // namespace detail

} // namespace kmipkit
