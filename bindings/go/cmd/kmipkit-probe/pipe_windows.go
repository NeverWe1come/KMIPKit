//go:build windows && !kmipkit_no_probe

package main

// Windows has no SIGPIPE: the write fails, and the library goes on.
func ignoreBrokenPipes() {}
