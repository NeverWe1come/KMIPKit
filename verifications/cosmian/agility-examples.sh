#!/usr/bin/env bash
# The examples of crypto-agility of every language (a policy, a store of
# a folder, a central server, a check of what the KMS can do, a rotation,
# a migration) against the KMS that verifications/cosmian/start.sh started:
# that each package makes its keys there as the policy says, refuses what it
# forbids, and follows a new version, against a real server and not only the
# fake one of the tests. The interoperability check of the packages, run every night by .github/workflows/interop.yml.
#
#   verifications/cosmian/agility-examples.sh <the certificates' folder>
#
# From the root of the repository, after building: cargo build -p
# kmipkit-ffi -p kmipkit-agility-ffi; mvn install of bindings/java and
# bindings/java-agility; dotnet build of
# bindings/csharp-agility/examples; cmake of bindings/cpp-agility into
# bindings/cpp-agility/build; make -C bindings/go-agility; the venv of
# bindings/python-agility with both packages (its README). The central
# server's certificate is the KMS's, for localhost, signed by the same
# authority as the client's.
set -u
certs=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
export KMIP_HOST=localhost KMIP_PORT="${KMIP_PORT:-5696}"
export KMIP_CA="$certs/ca.crt" KMIP_CERT="$certs/client.crt" KMIP_KEY="$certs/client.key"
export CENTRAL_CERT="$certs/server.crt" CENTRAL_KEY="$certs/server.key"
export KMIPKIT_LIBRARY="$root/target/debug/libkmipkit_c.so"
export KMIPKIT_AGILITY_LIBRARY="$root/target/debug/libkmipkit_agility_c.so"
export PKG_CONFIG_PATH="$root/bindings/go/.pkgconfig"
unset KMIP_PROFILE KMIP_TRACE
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A folder of a central server: the sample policy, given to every client.
central() {
    local folder="$work/central-$1"
    mkdir -p "$folder"
    cp docs/agility/samples/payments.yaml "$folder/"
    printf 'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n' > "$folder/clients.yaml"
    echo "$folder"
}

failed=()
run() {
    local name=$1
    shift
    echo "== $name"
    if ! "$@"; then
        failed+=("$name")
    fi
}

# Rust.
cargo build -q -p kmipkit-agility --examples --locked || failed+=("rust: build")
for example in policy policy_rollout policy_store policy_central policy_check policy_rotate policy_migrate; do
    run "rust: $example" target/debug/examples/"$example"
done

# C.
make -s -C crates/kmipkit-agility-ffi/examples || failed+=("c: build")
run "c: policy" crates/kmipkit-agility-ffi/examples/policy
run "c: policy_rollout" crates/kmipkit-agility-ffi/examples/policy_rollout
run "c: store" crates/kmipkit-agility-ffi/examples/store
run "c: central" crates/kmipkit-agility-ffi/examples/central "$(central c)"
run "c: policy_check" crates/kmipkit-agility-ffi/examples/policy_check "$(central c-check)"
run "c: policy_rotate" crates/kmipkit-agility-ffi/examples/policy_rotate
run "c: policy_migrate" crates/kmipkit-agility-ffi/examples/policy_migrate

# Java.
classes="$work/java"
version() { sed -n 's:^  <version>\(.*\)</version>$:\1:p' "$1/pom.xml"; }
path="bindings/java/target/kmipkit-$(version bindings/java).jar"
path+=":bindings/java-agility/target/kmipkit-agility-$(version bindings/java-agility).jar"
java=(java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path="$KMIPKIT_LIBRARY"
    -Dkmipkit.agility.library.path="$KMIPKIT_AGILITY_LIBRARY" -cp "$path:$classes")
javac -proc:none -cp "$path" -d "$classes" bindings/java-agility/examples/*.java || failed+=("java: build")
run "java: PolicyExample" "${java[@]}" PolicyExample
run "java: StoreExample" "${java[@]}" StoreExample
run "java: CentralExample" "${java[@]}" CentralExample "$(central java)"
run "java: PolicyCheckExample" "${java[@]}" PolicyCheckExample "$(central java-check)"
run "java: PolicyRolloutExample" "${java[@]}" PolicyRolloutExample
run "java: PolicyRotateExample" "${java[@]}" PolicyRotateExample
run "java: PolicyMigrateExample" "${java[@]}" PolicyMigrateExample

# C#.
csharp=(dotnet bindings/csharp-agility/examples/bin/Debug/net8.0/KmipKit.Agility.Examples.dll)
run "csharp: PolicyExample" "${csharp[@]}" PolicyExample
run "csharp: StoreExample" "${csharp[@]}" StoreExample
run "csharp: CentralExample" "${csharp[@]}" CentralExample "$(central csharp)"
run "csharp: PolicyCheckExample" "${csharp[@]}" PolicyCheckExample "$(central csharp-check)"
run "csharp: PolicyRolloutExample" "${csharp[@]}" PolicyRolloutExample
run "csharp: PolicyRotateExample" "${csharp[@]}" PolicyRotateExample
run "csharp: PolicyMigrateExample" "${csharp[@]}" PolicyMigrateExample

# C++.
cpp=bindings/cpp-agility/build/examples
run "c++: policy" "$cpp/agility_example_policy"
run "c++: store" "$cpp/agility_example_store"
run "c++: central" "$cpp/agility_example_central" "$(central cpp)"
run "c++: policy_check" "$cpp/agility_example_policy_check" "$(central cpp-check)"
run "c++: policy_rollout" "$cpp/agility_example_policy_rollout"
run "c++: policy_rotate" "$cpp/agility_example_policy_rotate"
run "c++: policy_migrate" "$cpp/agility_example_policy_migrate"

# Python.
python=bindings/python-agility/.venv/bin/python
run "python: policy.py" "$python" bindings/python-agility/examples/policy.py
run "python: store.py" "$python" bindings/python-agility/examples/store.py
run "python: central.py" "$python" bindings/python-agility/examples/central.py
run "python: policy_check.py" "$python" bindings/python-agility/examples/policy_check.py
run "python: policy_rollout.py" "$python" bindings/python-agility/examples/policy_rollout.py
run "python: policy_rotate.py" "$python" bindings/python-agility/examples/policy_rotate.py
run "python: policy_migrate.py" "$python" bindings/python-agility/examples/policy_migrate.py

# Go.
(cd bindings/go-agility && go build -o "$work/go/" ./examples/...) || failed+=("go: build")
run "go: policy" "$work/go/policy"
run "go: policy_rollout" "$work/go/policy_rollout"
run "go: store" "$work/go/store"
run "go: central" "$work/go/central" "$(central go)"
run "go: policy_check" "$work/go/policy_check" "$(central go-check)"
run "go: policy_rotate" "$work/go/policy_rotate"
run "go: policy_migrate" "$work/go/policy_migrate"

if [ ${#failed[@]} -ne 0 ]; then
    printf 'failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
echo "every example of crypto-agility ran against the server"
