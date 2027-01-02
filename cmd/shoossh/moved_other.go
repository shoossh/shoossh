//go:build !unix

package main

// runMoved does nothing: only Unix hosts run the verifier.
func runMoved() {}
