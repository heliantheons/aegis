package authenticate

import (
	"os"
	"testing"

	baseconfig "github.com/heliantheons/common/config"
)

func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "aegis-authenticate-test-")
	if err != nil {
		panic(err)
	}
	previous, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(directory+"/config.toml", []byte("[aegis]\n"), 0600); err != nil {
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
