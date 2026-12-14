package token

import (
	"os"
	"path/filepath"
	"testing"

	baseconfig "github.com/heliantheons/common/config"
)

func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "aegis-token-test-")
	if err != nil {
		panic(err)
	}
	previous, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "config.toml"), []byte("[aegis]\n"), 0o600); err != nil {
		panic(err)
	}
	if err := os.Chdir(directory); err != nil {
		panic(err)
	}
	baseconfig.LoadAegis()
	if err := os.Chdir(previous); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := os.RemoveAll(directory); err != nil {
		panic(err)
	}
	os.Exit(code)
}
