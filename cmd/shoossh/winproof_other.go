//go:build !windows

package main

import "github.com/shoossh/shoossh/internal/entra"

// osProofs: only Windows can vouch for the user to Entra.
var osProofs entra.ProofFunc
