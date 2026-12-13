"""The package against the fake server, as the C tests of
kmipkit-agility-ffi and the Java ones do."""

from __future__ import annotations

import dataclasses
import gc
import subprocess
import time
from datetime import timedelta
from pathlib import Path

import pytest
from kmipkit import Attributes, Client, Item, Options, Refused
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Operation, Tag, Version
from kmipkit.operations import CreateKeyPairRequest, CreateRequest, GetAttributesRequest

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    ChangeKind,
    Connection,
    FindingKind,
    Guard,
    Mode,
    Policy,
    PolicyTag,
    SigningKey,
    Source,
    Store,
    TrustedKey,
    Unavailable,
)

from .conftest import Server

POLICY = """\
format: 1
name: payments
serial: 7
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
      Cryptographic Length: 3072
rules:
  - rule: no-short-aes
    field: Cryptographic Length
    deny: [128]
"""

INVALID = (
    "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n"
)


def version(serial: int, denied: str) -> str:
    return (
        f"format: 1\nname: payments\nserial: {serial}\n"
        f"rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [{denied}]\n"
    )


def aes(length: int) -> CreateRequest:
    return CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length),
    )


def options(server: Server, **changes: object) -> Options:
    base = Options(
        host="localhost",
        port=server.port,
        ca_file=server.file("ca.pem"),
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        timeout_ms=10_000,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def test_policies(tmp_path: Path) -> None:
    with Policy.from_yaml(POLICY) as policy:
        assert policy.name == "payments"
        assert policy.serial == 7
        assert len(policy.version) == 16
        assert not policy.deprecated
        assert policy.recipes == ["payments-dek", "payments-signing"]
    with pytest.raises(AgilityError) as invalid:
        Policy.from_yaml(INVALID)
    assert invalid.value.status == agility.INVALID_POLICY
    assert invalid.value.line > 0, invalid.value
    assert invalid.value.key, invalid.value
    with pytest.raises(AgilityError) as missing:
        Policy.from_file(tmp_path / "nothing.yaml")
    assert missing.value.status == agility.IO
    (tmp_path / "payments.yaml").write_text(POLICY)
    assert Policy.from_file(tmp_path / "payments.yaml").name == "payments"
    closed = Policy.from_yaml(POLICY)
    closed.close()
    closed.close()
    with pytest.raises(ValueError, match="closed"):
        Guard(closed)


def keys(folder: Path, name: str) -> tuple[bytes, bytes]:
    """A new EC key pair, made by openssl: the private and public keys in PEM."""
    private = folder / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            str(private),
        ],
        check=True,
        capture_output=True,
    )
    public = subprocess.run(
        ["openssl", "pkey", "-in", str(private), "-pubout"], check=True, capture_output=True
    ).stdout
    return private.read_bytes(), public


def test_signatures(tmp_path: Path) -> None:
    private, public = keys(tmp_path, "ours")
    _, other = keys(tmp_path, "theirs")
    with (
        SigningKey(private) as signing,
        TrustedKey(public) as trusted,
        TrustedKey(other) as stranger,
    ):
        signed = signing.sign(POLICY)
        assert Policy.from_signed_yaml(signed, [trusted]).name == "payments"
        for text, by in ((signed, stranger), (POLICY, trusted)):
            with pytest.raises(AgilityError) as refused:
                Policy.from_signed_yaml(text, [by])
            assert refused.value.status == agility.INVALID_POLICY, refused.value
    with pytest.raises(AgilityError) as unreadable:
        SigningKey(b"not a key")
    assert unreadable.value.status == agility.SIGNATURE


def marked(client: Client, identifier: str) -> bool:
    """Whether the object `identifier` has the mark of the policies."""
    payload = client.send_raw(
        GetAttributesRequest(
            unique_identifier=identifier,
            attribute_references=[
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.APPLICATION_SPECIFIC_INFORMATION)
            ],
        )
    )
    attributes = payload.child(Tag.ATTRIBUTES)
    assert attributes is not None
    for information in attributes.children(Tag.APPLICATION_SPECIFIC_INFORMATION):
        namespace = information.child(Tag.APPLICATION_NAMESPACE)
        if namespace is not None and namespace.get_text() == agility.TAG_NAMESPACE:
            return True
    return False


def test_the_guard(server: Server) -> None:
    findings: list[agility.Finding] = []
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):
        guard.on_finding(findings.append)
        assert guard.mode == Mode.ENFORCE
        assert guard.tag == PolicyTag.APPLICATION_SPECIFIC_INFORMATION

        # Allowed, and marked.
        allowed = client.send(aes(256)).unique_identifier
        assert marked(client, str(allowed))

        # Refused by the rule: nothing is sent.
        with pytest.raises(Refused, match="no-short-aes") as refused:
            client.send(aes(128))
        assert refused.value.nothing_was_sent
        [finding] = findings
        assert finding.kind == FindingKind.REFUSED
        assert finding.policy == "payments"
        assert finding.rule == "no-short-aes"
        assert finding.operation == Operation.CREATE
        assert finding.enforced

        # Warn mode: sent as written, and reported.
        guard.mode = Mode.WARN
        client.send(aes(128))
        assert len(findings) == 2
        assert not findings[1].enforced

        # Without a listener, nothing is told.
        guard.on_finding(None)
        client.send(aes(128))
        assert len(findings) == 2
        guard.mode = Mode.ENFORCE

        # A key by recipe, with the recipe in its mark.
        created = guard.create_key(client, "payments-dek", "orders")
        assert created.public_key is None
        assert marked(client, created.unique_identifier)

        # A recipe no policy has: refused before anything is sent.
        with pytest.raises(AgilityError) as unknown:
            guard.create_key(client, "nothing", "x")
        assert unknown.value.status == agility.REFUSED

        # A pair, to send another way.
        pair = guard.key_request("payments-signing", "signer", Version.V2_1)
        assert isinstance(pair, CreateKeyPairRequest)
        assert pair.common_attributes is not None

        # The policy in force, and another one.
        assert [held.name for held in guard.policies()] == ["payments"]
        with Policy.from_yaml(version(1, "DES")) as other:
            guard.set_policy(other)
        client.send(aes(128))

        # The mark nowhere.
        guard.tag = PolicyTag.OFF
        assert guard.tag == PolicyTag.OFF
        assert not marked(client, str(client.send(aes(256)).unique_identifier))


def write(folder: Path, text: str) -> None:
    temporary = folder / ".payments.yaml.new"
    # As written: on Windows, text mode would turn each newline into \r\n,
    # and a signed policy changed after it was signed is refused.
    temporary.write_text(text, newline="")
    temporary.replace(folder / "payments.yaml")


def serial(guard: Guard) -> int:
    policies = guard.policies()
    return policies[0].serial if policies else 0


def test_the_store(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    told: list[agility.Change] = []
    with Store(Source.folder(tmp_path)) as store:
        store.on_change(told.append)
        with store.guard() as guard:
            assert [change.kind for change in told] == [ChangeKind.APPLIED]
            [stored] = store.policies()
            assert stored.policy.name == "payments"
            assert len(stored.fingerprint) == 64

            assert store.refresh() == []
            write(tmp_path, version(2, "DES, 3DES"))
            [change] = store.refresh()
            assert change.kind == ChangeKind.APPLIED
            assert change.policy == "payments"
            assert serial(guard) == 2

            write(tmp_path, INVALID)
            assert store.refresh()[0].kind == ChangeKind.INVALID
            assert serial(guard) == 2
            store.on_change(None)
            write(tmp_path, version(4, "DES"))
            store.refresh()
            assert len(told) == 3

    # A folder that does not exist: the first guard says so.
    with Store(Source.folder(tmp_path / "nothing"), when_unavailable=Unavailable.REFUSE) as store:
        with pytest.raises(AgilityError) as unavailable:
            store.guard()
        assert unavailable.value.status == agility.UNAVAILABLE

    # A source given to a store cannot be used again.
    source = Source.folder(tmp_path)
    Store(source).close()
    with pytest.raises(ValueError, match="closed"):
        Store(source)

    # A profile that does not exist.
    nowhere = Connection(
        "localhost",
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        profile=("Nothing", "1"),
    )
    with pytest.raises(AgilityError) as profile:
        Source.central(nowhere)
    assert profile.value.status == agility.CONFIGURATION


def test_the_central_server(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    (tmp_path / "clients.yaml").write_text(
        "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    )
    assert agility.validate(tmp_path) == []
    assert agility.validate(tmp_path / "nothing") != []

    with (
        CentralServer(
            tmp_path,
            server.file("server.pem"),
            server.file("server.key"),
            server.file("ca.pem"),
            address="127.0.0.1:0",
        ) as central,
        Store(
            Source.central(
                Connection(
                    "localhost",
                    port=central.port,
                    ca_file=server.file("ca.pem"),
                    certificate_file=server.file("client.pem"),
                    key_file=server.file("client.key"),
                )
            )
        ) as store,
        store.guard() as guard,
    ):
        assert central.address.startswith("127.0.0.1:"), central.address
        assert serial(guard) == 1

        # Deprecated: no longer applied.
        written = agility.deprecate(tmp_path, "payments")
        assert written.name == "payments.yaml"
        assert central.refresh() == ["payments"]
        store.refresh()
        assert serial(guard) == 0

        # Restored: applied again, a later serial.
        agility.restore(tmp_path, "payments")
        assert central.refresh() == ["payments"]
        store.refresh()
        assert serial(guard) == 3

        with pytest.raises(AgilityError) as failed:
            agility.deprecate(tmp_path, "nothing")
        assert failed.value.status == agility.FAILED
        status = central.status()
        assert "payments" in str(status) and "client" in str(status), status


def test_listeners_are_replaced_and_a_closed_guard_refuses(server: Server) -> None:
    first: list[agility.Finding] = []
    second: list[agility.Finding] = []
    with Policy.from_yaml(POLICY) as policy:
        guard = Guard(policy)
    with Client(options(server, request_hook=guard.hook)) as client:
        guard.on_finding(first.append)
        guard.on_finding(second.append)
        with pytest.raises(Refused):
            client.send(aes(128))
        assert (len(first), len(second)) == (0, 1)

        # Closed, it refuses everything: the policies are always followed.
        guard.close()
        with pytest.raises(Refused, match="closed"):
            client.send(aes(256))


def test_a_store_reads_on_its_own_and_its_guards_keep_it(tmp_path: Path) -> None:
    private, public = keys(tmp_path, "ours")
    folder = tmp_path / "policies"
    folder.mkdir()
    serials = tmp_path / "serials.json"
    with SigningKey(private) as signing, TrustedKey(public) as trusted:
        write(folder, signing.sign(version(1, "DES")))
        with Policy.from_yaml(version(1, "DES")) as floor:
            # Nothing but the guard holds the store: it still reads every 20 ms.
            guard = Store(
                Source.folder(folder),
                every=timedelta(milliseconds=20),
                floor=floor,
                signed_by=[trusted],
                remember_serials=serials,
            ).guard()
        gc.collect()
        write(folder, signing.sign(version(2, "DES")))
    deadline = time.monotonic() + 10
    while serial(guard) != 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert serial(guard) == 2
    assert "payments" in serials.read_text()
    guard.close()


def test_the_options_of_a_central_server_arrive(tmp_path: Path, server: Server) -> None:
    folder, elsewhere = tmp_path / "policies", tmp_path / "elsewhere"
    folder.mkdir()
    elsewhere.mkdir()
    write(folder, version(1, "DES"))
    clients = elsewhere / "who.yaml"
    clients.write_text("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n")
    with CentralServer(
        folder,
        server.file("server.pem"),
        server.file("server.key"),
        server.file("ca.pem"),
        address="127.0.0.1:0",
        every=timedelta(seconds=30),
        ping_every=timedelta(seconds=30),
        clients=clients,
        state=elsewhere / "state",
        handshakes=(4, 2),
        handshake_timeout=timedelta(seconds=2),
        max_connections=8,
    ) as central:
        assert central.status()
    assert (elsewhere / "state" / "status.json").is_file()
