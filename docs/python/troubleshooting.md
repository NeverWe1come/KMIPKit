# Troubleshooting

The failures people meet first, each with the message it really prints:
every block below is the output of
[`tests/guide.py`](../../bindings/python/tests/guide.py), compared with
this page by the tests on Linux (with OpenSSL's file names and line
numbers, and durations, left out of the comparison: they change with the
OpenSSL build). Read the hint first: it names the setting to look at.

| Symptom | Section |
|---|---|
| `OSError` at the first use of the package, `... has ABI ...` | [The library is not found](#the-library-is-not-found) |
| `TLS: ... certificate verify failed` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted) |
| `CONNECTION: ... certificate required` | [The server wants a client certificate](#the-server-wants-a-client-certificate) |
| `CONFIGURATION: invalid transport settings: ...` | [The certificate or key cannot be read](#the-certificate-or-key-cannot-be-read) |
| `CONNECTION: ... refused`, `TIMEOUT`, `reset by peer` | [Nothing answers, or the connection is closed](#nothing-answers-or-the-connection-is-closed) |
| `SERVER: ... Operation Not Supported` | [The server does not do that](#the-server-does-not-do-that) |
| `SERVER: ...` naming a mask or an enumeration value, over JSON or XML | [The server does not read a form KMIP allows](#the-server-does-not-read-a-form-kmip-allows) |
| `INVALID_ARGUMENT: the profile of ... was not prepared for ...` | [The server has no profile for that version](#the-server-has-no-profile-for-that-version) |
| `INVALID_RESPONSE: ...` | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `POOL_TIMEOUT` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| A call that never returns, Ctrl+C that does nothing | [A call that hangs](#a-call-that-hangs) |

## The library is not found

The package is Python; the work is done by the native library `kmipkit_c`,
which it loads the first time it is used. When none of the places it looks
in has it ([how it is found](install.md#how-the-library-is-found)):

<!-- python-output: guide#not-found -->
```text
OSError: the KMIPKit C library (kmipkit_c) cannot be loaded; build it with `cargo build -p kmipkit-ffi` and name it in KMIPKIT_LIBRARY, or give its path to kmipkit.load_library(). Tried: lib/libkmipkit_c.so: lib/libkmipkit_c.so: cannot open shared object file: No such file or directory
```

The message ends with every path tried and why each failed. Build the
library and name it:

```bash
cargo build -p kmipkit-ffi --release
export KMIPKIT_LIBRARY="$PWD/target/release/libkmipkit_c.so"   # .dylib on macOS, kmipkit_c.dll on Windows
```

**A library for another processor or system** fails to load too. On Linux
glibc says the same as for a missing file, which misleads; this is a
library made for arm64 loaded by an x86-64 Python:

<!-- python-output: guide#wrong-machine -->
```text
OSError: the KMIPKit C library (kmipkit_c) cannot be loaded; build it with `cargo build -p kmipkit-ffi` and name it in KMIPKIT_LIBRARY, or give its path to kmipkit.load_library(). Tried: lib/libkmipkit_c.so: lib/libkmipkit_c.so: cannot open shared object file: No such file or directory
```

When the file is there and the message says it is not, compare
`file "$KMIPKIT_LIBRARY"` with `python -c "import platform;
print(platform.machine())"`: a library built on another machine, a 32-bit
Python, an arm64 Python under Rosetta on macOS. On Windows the message is
`[WinError 193] %1 is not a valid Win32 application`, and a missing
OpenSSL DLL beside it is `[WinError 126] The specified module could not be
found` ([install](install.md#building-the-library)).

**A library of another binary interface** is refused. The package is
generated for one ABI of the library (`1` today), and a library of another
gives `OSError: <file>: it has ABI 2 of the KMIPKit library, and this
package needs ABI 1: use a release of kmipkit_c with ABI 1
(docs/releases.md), or kmipkit.load_library(check_abi=False) to load it
anyway`. A file that is not the KMIPKit library, or one too old to have an
ABI, gives `OSError: <file>: it has no function kmip_abi_version: it is not
the KMIPKit library, or one older than this package can use (it needs ABI
1)`.

**A library of the package's ABI but older than it** (an older release or
build) loads but lacks a function: `OSError: ... has no function kmip_...:
it is not the KMIPKit library this package was generated for`.

Either way, use a library of the package's ABI, the release the package
was generated against or newer
([releases](../releases.md#the-abi-of-the-c-library)), or rebuild it from
the same checkout as the package. `kmipkit.abi_version()` and
`kmipkit.library_version()` say what was loaded.

## The server's certificate is not trusted

Without `ca_file` (or `ca_pem`), the client trusts the system's
authorities, and a KMIP server's certificate is usually signed by a private
one:

<!-- python-output: guide#untrusted -->
```text
TLS: TLS handshake failed: the handshake failed: error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:../ssl/statem/statem_clnt.c:2124:: self-signed certificate in certificate chain
hint: check `Options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

Give the authority that signed the server's certificate: `ca_file`, in
PEM. If the server's certificate is for a name other than the one
connected to (here an IP address):

<!-- python-output: guide#name-mismatch -->
```text
TLS: TLS handshake failed: the handshake failed: error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:../ssl/statem/statem_clnt.c:2124:: IP address mismatch
hint: check `Options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

Use the name in the certificate as `host`, or give it as `server_name`
([connecting](connecting.md#the-servers-certificate)). To see what a server
presents: `openssl s_client -connect host:5696 -showcerts </dev/null`.

## The server wants a client certificate

Under TLS 1.3, a server that requires a client certificate says so after
the handshake, when the client first reads, so it is a `ConnectionFailure`
rather than a `TlsError`:

<!-- python-output: guide#no-client-certificate -->
```text
CONNECTION: connection failed: error:0A00045C:SSL routines:ssl3_read_bytes:tlsv13 alert certificate required:../ssl/record/rec_layer_s3.c:918:SSL alert number 116
hint: the server did not accept the client's certificate, or wants one: `certificate_file` and `key_file` of `Options`.
```

Which side ends first decides the wording: when the server has closed the
connection before the client reads, the same failure arrives as an
unexpected end of the connection, without the alert and without the hint.

Give `certificate_file` and `key_file` (or `certificate_pem` and
`key_pem`, or `pkcs12`). A server that rejects the certificate given (not
signed by an authority it trusts, or not the user it knows) ends the same
way, with another alert.

## The certificate or key cannot be read

Every file is read when the client is made, before connecting. A key that
is not the certificate's:

<!-- python-output: guide#key-mismatch -->
```text
CONFIGURATION: invalid transport settings: invalid identity: error:05800074:x509 certificate routines:ossl_x509_check_private_key:key values mismatch:../crypto/x509/x509_cmp.c:413:
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A certificate in DER, where PEM is expected (`openssl x509 -in ca.der
-inform DER -out ca.pem` converts it):

<!-- python-output: guide#der -->
```text
CONFIGURATION: invalid transport settings: no CA certificate in the PEM
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A path that is not there:

<!-- python-output: guide#missing-file -->
```text
CONFIGURATION: invalid transport settings: cannot read /etc/kms/ca.pem: No such file or directory (os error 2)
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A PKCS #12 archive with the wrong password:

<!-- python-output: guide#pkcs12-password -->
```text
CONFIGURATION: invalid transport settings: invalid PKCS#12 archive: error:11800071:PKCS12 routines:PKCS12_parse:mac verify failure:../crypto/pkcs12/p12_kiss.c:71:
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

**A private key encrypted with a passphrase** needs it in
`key_passphrase` ([connecting](connecting.md#who-the-client-is-mutual-tls)).
Without it, connecting fails at once, and nothing is asked on the terminal:
`CONFIGURATION: invalid transport settings: the private key is encrypted
and no passphrase was given for it`, with a hint that names
`Options.key_passphrase`. A passphrase that is not the key's fails with
`cannot decrypt the private key with the passphrase`.

## Nothing answers, or the connection is closed

Nothing listens at that port:

<!-- python-output: guide#refused -->
```text
CONNECTION: connection failed: Connection refused (os error 111)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS usually has another).
```

A name that cannot be resolved reads, on Linux, `CONNECTION: connection
failed: cannot find the address of kms.example.com: failed to lookup
address information: Name or service not known`, and its hint says to
check the name and the DNS. Check the spelling of `host`, and that the
machine can resolve it (`getent hosts kms.example.com`). In both cases
nothing left the program: `nothing_was_sent` is true.

TTLV over TLS sent to a port that expects HTTPS: the server waits for an
HTTP request that never comes, and the client for an answer, until the
timeout (here half a second):

<!-- python-output: guide#tls-to-https -->
```text
TIMEOUT: connection failed: Resource temporarily unavailable (os error 11)
hint: the server did not answer in time: `Options.timeout_ms` sets how long to wait (30 seconds unless told otherwise). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `Options.https`.
```

HTTPS sent to a port that expects TTLV: the server cannot read the request
and closes the connection:

<!-- python-output: guide#https-to-tls -->
```text
CONNECTION: connection failed: Connection reset by peer (os error 104)
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`certificate_file` and `key_file` of `Options`) or not accept this one, or it may not speak this transport or encoding on this port (`Options.https`, `Options.encoding`).
```

Ask the server's administrator which port speaks what: 5696 is KMIP's port
for TTLV over TLS; HTTPS is usually on another, with `https=True` and
perhaps another `https_path`.

## The server does not do that

A server implements a part of KMIP. The test server of the repository has
the life of a key, its attributes, *Locate*, *Encrypt* and *Decrypt*
([which](../testing.md#the-fake-server)), and no *Sign*:

<!-- python-output: guide#not-supported -->
```text
SERVER: the server answered Operation Failed (Operation Not Supported): Sign is not supported (result reason: OPERATION_NOT_SUPPORTED)
hint: the server does not offer what the request asks. `Client.query` with `QueryFunction.QUERY_OPERATIONS` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

`client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])` lists
what a server says it does; the
[verification battery](../../verifications/python/README.md) tries it.

## The server does not read a form KMIP allows

Over JSON and XML, KMIP allows two forms of some values, and a server must
read both: a mask by the names of its bits (`"Encrypt|Decrypt"`) or as its
number (`12`), an enumeration value by name or in hexadecimal. The client
writes the first, as KMIP's own test cases do. A server that reads only the
second refuses the request; when its message sounds like it, the hint says
which setting writes the other form and which profiles the library has:
`mask_names = MaskNames.NUMBER` in `Options` or `Call` writes their numbers
instead ... its profile (`Options.profile`) sets everything it needs:
`Profile.find("Cosmian KMS", "5.30.0")`.

If the server is one the library has a profile for, give it as
`Options.profile`; if not, set the field the hint names in `Options`, or in
the `Call` of the one request that needs it
([connecting](connecting.md#a-server-that-is-not-strict-its-profile)). Over
TTLV none of this arises: TTLV has one form.

## The server answers something the library does not read

`InvalidResponse` (`Status.INVALID_RESPONSE`): the answer is not what KMIP
defines for that request. The server may have done what was asked.

1. Turn on [a trace](diagnostics.md#a-trace-of-every-exchange) and look at
   the message. JSON or XML that is not KMIP, and TTLV that is not valid
   (step 3), are not in it: the trace has only the failure, and the
   message of the error says where and what was found. To see that answer,
   `keep_unread_answer` keeps its start in the error, as
   `error.unread_answer` ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read));
   only while diagnosing, since it can hold secrets.
2. If the message names attributes that are not as KMIP defines them, the
   hint names the setting: `unreadable_attributes=UnreadableAttributes.KEEP`
   in `Options` (or in the `Call` of one request) reads the rest and keeps
   those attributes as they arrived, in the response's `unread_attributes`.
3. If the message says `the response is not valid KMIP JSON` (or `XML`), the answer
   arrived whole but is not KMIP in that encoding: a name KMIP does not
   define, a document that is not JSON or XML. A server that writes names
   of its own is read with its profile (`Options.profile`,
   [connecting](connecting.md#a-server-that-is-not-strict-its-profile)).
   The same request over TTLV, which has no names, may be read, and there
   `client.send_raw` (below) shows what the server answered; in JSON or
   XML a raw send cannot read this answer either, and `keep_unread_answer`
   is what shows it. This is not a failure of the connection: the exchange
   worked.
4. If the server is a product with items of its own, see
   [vendors](vendors.md).

To see what the server answered, as items, `client.send_raw(request)` sends
the request as always and gives the payload unread. Nothing is set apart or
rewritten, whatever `unreadable_attributes` says
([profiles](../profiles.md#what-a-raw-send-gives)):

```python
from kmipkit import operations

payload = client.send_raw(operations.GetAttributesRequest(unique_identifier=key))
print(payload.describe())  # Byte Strings hidden
```

`await async_pool.send_raw(request)` of an `AsyncPool` does the same, with
the same guarantee.

## The server has no profile for that version

A profile is prepared for the versions of the product it was measured
against, and `Profile.find` refuses any other:

<!-- python-output: guide#unknown-profile -->
```text
INVALID_ARGUMENT: the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

A newer version may have fixed what the profile works around, or broken
something else: the library does not guess. If the server behaves as the
version named did, ask for that one; if not, set the fields of `Options`
it needs ([settings](settings.md#how-the-library-behaves-with-a-server)).

## The pool has no free connection

Every connection was lent for longer than `pool_wait_ms` (here 1 ms):

<!-- python-output: guide#pool-timeout -->
```text
POOL_TIMEOUT: no connection of the pool was free after 1ms
hint: every connection was in use: make the pool larger, wait longer (`Options.pool_wait_ms`), or give clients back sooner.
```

Give clients back sooner (the end of their `with` block), make the pool
larger, or wait longer ([concurrency](concurrency.md#several-threads-a-pool)).
By default a pool waits for ever, which looks like a call that hangs.

## A call that hangs

A call waits for the server for `timeout_ms` (30 seconds by default) for
each read and write, and Ctrl+C is not seen until it returns
([concurrency](concurrency.md#a-call-cannot-be-interrupted)). A `Pool.get`
waits for ever unless `pool_wait_ms` says otherwise, and a listener's
`accept` 5 minutes unless `accept_timeout_ms` says otherwise (another
thread can end it within a few milliseconds with `listener.close()`:
[stopping](server-requests.md#more-than-one-server-and-stopping)). A trace
shows the last thing that happened ([diagnostics](diagnostics.md#a-trace-of-every-exchange)); in a
program that is stuck, `py-spy dump --pid` shows where each thread is
(and a program started with `python -X faulthandler` prints it when sent
`SIGABRT`, which also ends it).

## Still not working

[Diagnostics](diagnostics.md) has the tools in the order that finds things
soonest. The project has one maintainer: when reporting what is wrong,
give the trace (which shows no key material) and the versions: `python -c "import kmipkit;
print(kmipkit.__version__, kmipkit.library_version(), kmipkit.abi_version())"`.
