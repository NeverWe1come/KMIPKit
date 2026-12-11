#!/usr/bin/env python3
"""A PreToolUse hook of Claude Code (.claude/settings.json): the rules of
the commits of this repository, kept by the tool instead of by memory.

- Every commit is signed off (DCO): `git commit -s`, or a message (`-m`,
  or a file given with `-F`) that has a `Signed-off-by:` line.
- Files are added by name: never `git add -A`, `--all`, `-u` or `.`, which
  take whatever else is in the tree.

It reads the call as JSON on its standard input. Exit 2 refuses the call
and tells Claude why; 0 lets it through.
"""

import json
import os
import re
import shlex
import sys


def commands(line):
    """The simple commands of a shell line, each as a list of words."""
    try:
        words = shlex.split(line, posix=True)
    except ValueError:
        return []
    found, current = [], []
    for word in words:
        if word in ("&&", "||", ";", "|"):
            found.append(current)
            current = []
        else:
            current.append(word)
    found.append(current)
    return found


def git(words):
    """`git SUBCOMMAND ARGS...` without git's own options (`-C DIR`)."""
    if not words or os.path.basename(words[0]) != "git":
        return None, []
    rest = words[1:]
    while rest and rest[0].startswith("-"):
        rest = rest[2:] if rest[0] in ("-C", "-c") else rest[1:]
    return (rest[0], rest[1:]) if rest else (None, [])


def signed(arguments, cwd):
    message_file = None
    for i, word in enumerate(arguments):
        if word == "--signoff" or re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", word):
            return True
        if word in ("-m", "--message") and i + 1 < len(arguments):
            if "Signed-off-by:" in arguments[i + 1]:
                return True
        if word in ("-F", "--file") and i + 1 < len(arguments):
            message_file = arguments[i + 1]
        elif word.startswith("--file="):
            message_file = word.split("=", 1)[1]
    if message_file:
        path = os.path.join(cwd, os.path.expanduser(message_file))
        try:
            with open(path, encoding="utf-8") as text:
                return "Signed-off-by:" in text.read()
        except OSError:
            # Written by the same command line: the commit itself will say.
            return True
    return False


def main():
    try:
        call = json.load(sys.stdin)
    except ValueError:
        return 0
    line = call.get("tool_input", {}).get("command", "")
    cwd = call.get("cwd") or os.getcwd()
    for statement in line.splitlines():
        for words in commands(statement):
            subcommand, arguments = git(words)
            if subcommand == "commit" and not signed(arguments, cwd):
                print(
                    "This repository signs off every commit (DCO): use git commit -s, "
                    "or put the Signed-off-by line in the message.",
                    file=sys.stderr,
                )
                return 2
            if subcommand == "add" and set(arguments) & {"-A", "--all", "-u", "--update", "."}:
                print(
                    "Add files by their names (git add -- PATH...), "
                    "not with -A, --all, -u or .",
                    file=sys.stderr,
                )
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
