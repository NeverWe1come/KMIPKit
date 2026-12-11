"""The connection itself: the versions of TLS the server accepts, and
whether it can be reached at an IPv6 address. The KMIP Profiles require TLS
1.2 or later; the library offers nothing older.

The counterpart of verifications/c/checks_connection.c and
verifications/rust/src/checks/connection.rs."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

from kmipkit.constants import QueryFunction, TlsVersion
from kmipkit.operations import QueryRequest

from ..catalogue import Area
from ..harness import Reach, Session
from ..options import option

_said = False  # whether the line that the IPv6 check is not tried was printed


def _query(s: Session) -> bool:
    request = QueryRequest(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
    return s.go("Query", request) is not None


def ipv6_address() -> str | None:
    """--ipv6-host, else --host if it is an IPv6 address or a name with one."""
    address = option("ipv6-host")
    if address is not None:
        return address
    host = option("host")
    if host is None:
        return None
    try:
        return host if ipaddress.ip_address(host).version == 6 else None
    except ValueError:
        pass
    # Every address of the name, as when connecting, and the first of IPv6:
    # asking for IPv6 only would make some up (::1 for localhost).
    try:
        found = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)
    except OSError:
        return None
    return next((str(one[4][0]) for one in found if one[0] == socket.AF_INET6), None)


def _tls_1_2(s: Session, argument: Any) -> bool:
    s.reach(Reach(maximum_tls=TlsVersion.TLS_1_2))
    return _query(s)


def _tls_1_3(s: Session, argument: Any) -> bool:
    s.reach(Reach(minimum_tls=TlsVersion.TLS_1_3))
    return _query(s)


def _ipv6(s: Session, address: str) -> bool:
    s.reach(Reach(address=address))
    s.note(f"address: {address}")
    return _query(s)


def run(s: Session) -> None:
    global _said
    area = Area.CONNECTION
    s.check(
        area,
        "TLS 1.2",
        "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most",
        _tls_1_2,
    )
    s.check(
        area,
        "TLS 1.3",
        "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only",
        _tls_1_3,
    )
    address = ipv6_address()
    if address is None:
        only = option("only")
        if (only is None or only in "IPv6") and not _said:
            _said = True
            print("IPv6: not tried: --host has no IPv6 address, and --ipv6-host gives none")
        return
    s.check(
        area,
        "IPv6",
        "an IPv6 address of the server",
        "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
        "--host has)",
        _ipv6,
        address,
    )
