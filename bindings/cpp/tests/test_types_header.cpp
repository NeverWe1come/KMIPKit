// <kmipkit/types.hpp> alone, with nothing before it: its types own items, which must be complete.

#include <kmipkit/types.hpp>

int main() {
    const kmipkit::CallOptions call{};
    const kmipkit::ResponseInfo info{};
    return call.extensions.empty() && info.unread_attributes.empty() ? 0 : 1;
}
