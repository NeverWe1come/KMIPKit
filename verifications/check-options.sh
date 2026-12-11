#!/bin/sh
# check-options.sh PROGRAM [ARGUMENTS...]: the switches of a battery, which
# are the same in every language. In the environment a switch says which: 0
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
[ "$failed" = 0 ] && echo "the switches are read as they must be"
exit "$failed"
