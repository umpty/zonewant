//go:build covertest

package main

// The tests build the program with this tag, so that it holds the same
// packages as the test binary and the coverage of the program is counted.
import _ "github.com/umpty/zonewant/internal/dnstest"
