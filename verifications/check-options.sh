#!/bin/sh
# check-options.sh PROGRAM [ARGUMENTS...]: the switches, the ports, the
# lists and the IPv6 address of a battery, which are the same in every language. In the environment a switch says which: 0
# is not yes, and what is neither is an error said before anything is done.
# There is no server: nothing here connects to one but to fail.
set -u
failed=0

# try CODE WORDS COMMAND...: the command ends with CODE and says WORDS.
try() {
    code=$1 words=$2
    shift 2
    said=$("$@" 2>&1)
    got=$?
    case $said in
    *"$words"*) ;;
    *) got="$got, without \"$words\"" ;;
    esac
    if [ "$got" != "$code" ]; then
        echo "expected $code, got $got: $*" >&2
        echo "$said" | head -5 >&2
        failed=1
    fi
}

required="--host is required"
for no in 0 false NO off ""; do
    try 1 "$required" env KMIPKIT_INTEROP_HELP="$no" "$@"
done
for yes in 1 true YES on; do
    try 0 "Usage:" env KMIPKIT_INTEROP_HELP="$yes" "$@"
done
for switch in HELP INSECURE VERBOSE; do
    try 1 "KMIPKIT_INTEROP_$switch is \"nope\"" \
        env "KMIPKIT_INTEROP_$switch=nope" "$@" --host 127.0.0.1 --tls-port 1
done
try 1 "takes no value" "$@" --insecure=no
for port in 0 65536 -1 x; do
    try 1 "--tls-port $port: a port is a number from 1 to 65535" \
        "$@" --host 127.0.0.1 --tls-port "$port"
done
try 1 "--https-port 0: a port is a number from 1 to 65535" \
    env KMIPKIT_INTEROP_HTTPS_PORT=0 "$@" --host 127.0.0.1
try 1 "--connection always: persistent or per-request" \
    "$@" --host 127.0.0.1 --tls-port 1 --connection always
for list in transports versions; do
    try 1 "--$list ,: the list is empty" "$@" --host 127.0.0.1 --tls-port 1 "--$list" ,
done
for address in 127.0.0.1 ::ffff:127.0.0.1 localhost; do
    try 1 "--ipv6-host $address: not an IPv6 address" \
        "$@" --host 127.0.0.1 --tls-port 1 --ipv6-host "$address"
done
[ "$failed" = 0 ] && echo "the options are read as they must be"
exit "$failed"
