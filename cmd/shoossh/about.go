package main

import (
	"os"
	"path/filepath"

	"github.com/shoossh/shoossh/internal/settings"
)

// aboutLines are the lines of the tray's About menu: what's installed, and
// where its files are.
func (t *trayApp) aboutLines() []string {
	b := currentBuild()
	lines := []string{"shoossh " + b.Version}
	if b.Commit != "" {
		lines = append(lines, "Commit: "+b.Commit)
	}
	if b.Built != "" {
		lines = append(lines, "Built from: "+b.Built)
	}
	lines = append(lines, "Go: "+b.Go+", "+b.Platform)
	if exe, err := os.Executable(); err == nil {
		lines = append(lines, "Program: "+exe)
	}
	return append(lines,
		"Settings: "+filepath.Join(t.g.dir, settings.FileName),
		"Log: "+t.g.trayLogPath())
}
