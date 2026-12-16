# The probe

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/probe.cpp`](../../bindings/cpp/examples/probe.cpp). See
also [the profile probe](../probe.md).

When `kmipkit::has_probe()` is true (the default in release builds of
`kmipkit_c`), the C++ binding exposes `kmipkit::Probe` to measure what a KMIP
server supports and generate a profile YAML and Markdown report without leaving
test objects behind on the server.

## Running a probe programmatically

```cpp
using namespace kmipkit;

ProbeOptions opts{};
opts.connection.host = "kms.example.com";
opts.connection.ca_file = "/etc/kms/ca.pem";
opts.connection.certificate_file = "/etc/kms/client.pem";
opts.connection.key_file = "/etc/kms/client.key";
opts.tls_port = 5696;
opts.product = "Example KMS";
opts.product_version = "1.0.0";

auto report = Probe::run(opts);
std::cout << report.profile_yaml << '\n';
std::cout << report.report_markdown << '\n';

// Load the measured profile directly
auto profile = Profile::from_string(report.profile_yaml, opts.product_version.value());
```

The ports are `opts.tls_port` and `opts.https_port`. `opts.connection.port`
stays 0, as `ProbeOptions` leaves it: set it back to 0 if you assign the whole
`opts.connection`. It has no `trace` either: `Probe::run` refuses one.

To interrupt a long probe cleanly from another thread, pass a
`kmipkit::ProbeStop` via `opts.stop` and call `stop.stop()`.

## Running the CLI entry point

`kmipkit::Probe::command(args)` invokes the embedded `kmipkit-probe` CLI with
the same flags as the standalone binary (pass arguments without `argv[0]`):

```cpp
std::int32_t exit_code = kmipkit::Probe::command({"--help"});
```
