package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAboutLines(t *testing.T) {
	old := version
	version = "0.1.99"
	t.Cleanup(func() { version = old })
	dir := t.TempDir()
	lines := (&trayApp{g: &globalFlags{dir: dir}}).aboutLines()
	if lines[0] != "shoossh 0.1.99" {
		t.Errorf("first line = %q", lines[0])
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{"Settings: " + filepath.Join(dir, "settings.json"), "tray.log", runtime.Version()} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
}
