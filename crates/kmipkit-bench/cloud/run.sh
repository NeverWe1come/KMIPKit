#!/bin/sh
# run.sh CLIENT SERVER [OUTPUT]: the benchmark of docs/performance.md on two
# machines of a cloud, from this one.
#
# CLIENT and SERVER are what `ssh` reaches them by (an alias of
# ~/.ssh/config, or user@host). Both run Ubuntu 24.04 or newer, and the
# user has sudo. The client must reach the server on the ports 5696 and 9998
# (Cosmian KMS) and 5697 and 9997 (the instant server of kmipkit-bench);
# nothing else needs to.
#
# What it does:
#   1. Copies the commit checked out here (git archive HEAD) to both.
#   2. Installs what building needs (and Docker on the server), and Rust
#      with rustup if `cargo` is not there.
#   3. Builds kmipkit-bench in release on both.
#   4. Starts on the server Cosmian KMS 5.30.0 (verifications/cosmian) and
#      the instant server (`kmipkit-bench serve`), published to the network.
#   5. Runs on the client: `codec`, `local`, `run` against the instant
#      server, and `run` against Cosmian KMS (with its profile).
#   6. Brings the four reports to OUTPUT (default: bench-results/<date>),
#      and stops both servers.
#
# SERVER_ADDRESS: the server's address as the client reaches it (default:
# the first address `hostname -I` gives on the server, its private one on
# EC2). BENCH_SECONDS, BENCH_WARMUP: the window of each scenario (default 5
# and 1). Nothing is left running; the machines are not stopped.
set -eu

client=${1:?usage: run.sh CLIENT SERVER [OUTPUT]}
server=${2:?usage: run.sh CLIENT SERVER [OUTPUT]}
output=${3:-bench-results/$(date -u +%Y-%m-%d-%H%M)}
seconds=${BENCH_SECONDS:-5}
warmup=${BENCH_WARMUP:-1}
top=$(git rev-parse --show-toplevel)
commit=$(git -C "$top" rev-parse --short HEAD)
mkdir -p "$output"

say() { printf 'run.sh: %s\n' "$*" >&2; }

# What both machines need, and the sources of this commit.
prepare() {
    host=$1
    extra=$2
    say "$host: packages, Rust and the sources of $commit"
    ssh "$host" "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config libssl-dev curl $extra >/dev/null &&
        { command -v cargo >/dev/null || [ -x ~/.cargo/bin/cargo ] ||
          curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null; } &&
        rm -rf ~/kmipkit && mkdir -p ~/kmipkit"
    git -C "$top" archive --format=tar HEAD | ssh "$host" "tar -x -C ~/kmipkit"
    say "$host: building kmipkit-bench"
    ssh "$host" "cd ~/kmipkit && ~/.cargo/bin/cargo build -q --release -p kmipkit-bench"
}

# The EC2 instance type, if the machine is one (IMDSv2), for the reports.
instance() {
    ssh "$1" 'token=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token \
        -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null) &&
        curl -s -m 2 -H "X-aws-ec2-metadata-token: $token" \
        http://169.254.169.254/latest/meta-data/instance-type 2>/dev/null' || true
}

prepare "$server" docker.io
prepare "$client" ""
address=${SERVER_ADDRESS:-$(ssh "$server" "hostname -I | cut -d' ' -f1")}
server_type=$(instance "$server")
client_type=$(instance "$client")
where="server ${server_type:-machine} at $address, client ${client_type:-machine}"

say "$server: starting Cosmian KMS and the instant server"
ssh "$server" "set -e; cd ~/kmipkit
    sudo docker rm -f cosmian-kms >/dev/null 2>&1 || true
    sudo env KMIPKIT_COSMIAN_BIND=0.0.0.0 sh verifications/cosmian/start.sh ~/kmipkit/cosmian-certs
    sudo chmod -R a+rX ~/kmipkit/cosmian-certs
    pkill -x kmipkit-bench || true
    nohup target/release/kmipkit-bench serve ~/kmipkit/instant-certs \
        --tls-port 5697 --https-port 9997 >~/kmipkit/serve.log 2>&1 </dev/null &
    sleep 2; head -1 ~/kmipkit/serve.log"

say "copying the certificates to $client"
ssh "$client" "mkdir -p ~/kmipkit/certs/cosmian ~/kmipkit/certs/instant"
for file in ca.crt client.crt client.key; do
    ssh "$server" "cat ~/kmipkit/cosmian-certs/$file" | ssh "$client" "cat >~/kmipkit/certs/cosmian/$file"
done
for file in ca.pem client.pem client.key; do
    ssh "$server" "cat ~/kmipkit/instant-certs/$file" | ssh "$client" "cat >~/kmipkit/certs/instant/$file"
done

bench="cd ~/kmipkit && target/release/kmipkit-bench"
window="--seconds $seconds --warmup $warmup"
say "$client: without a network"
ssh "$client" "$bench codec $window --output codec.md"
say "$client: the instant server on the same machine"
ssh "$client" "$bench local $window --output local.md"
say "$client: the instant server on the other machine"
ssh "$client" "$bench run $window --host $address --tls-port 5697 --https-port 9997 \
    --server-name localhost --ca certs/instant/ca.pem \
    --cert certs/instant/client.pem --key certs/instant/client.key \
    --name 'the instant server of kmipkit-bench, $where' --output instant.md"
say "$client: Cosmian KMS 5.30.0 on the other machine"
ssh "$client" "$bench run $window --host $address --server-name localhost \
    --wires ttlv-tls,ttlv-https,json-https --profile 'Cosmian KMS 5.30.0' \
    --ca certs/cosmian/ca.crt --cert certs/cosmian/client.crt --key certs/cosmian/client.key \
    --name 'Cosmian KMS 5.30.0 in Docker, $where' --output cosmian.md"

for report in codec local instant cosmian; do
    ssh "$client" "cat ~/kmipkit/$report.md" >"$output/$report.md"
done
say "$server: stopping both servers"
ssh "$server" "sudo docker rm -f cosmian-kms >/dev/null; pkill -x kmipkit-bench || true"
say "the reports of $commit are in $output"
