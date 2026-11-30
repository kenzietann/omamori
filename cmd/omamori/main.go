package main

import (
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kenzietann/omamori/internal/appconfig"
	"github.com/kenzietann/omamori/internal/hostservice"
	"github.com/kenzietann/omamori/internal/keystore"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func main() {
	// A store that cannot be made leaves the keys unsaved, and everything else works.
	var keys taskrun.KeyStore
	if store, err := keystore.New(keystore.DefaultService); err == nil {
		keys = store
	}

	os.Exit(run(os.Args[1:], environment{
		managedDatabase: hostservice.InstalledDatabase,
		keys:            keys,
		settingsPath:    appconfig.Path,
		stdout:          os.Stdout,
		stdin:           os.Stdin,
		keyboard:        isTerminal(os.Stdin),
		stderr:          os.Stderr,
		lookupEnv:       os.Getenv,
		home:            os.UserHomeDir,
		// The pages before a run are full-screen. A run leaves the full-screen mode by itself and prints
		// into the normal terminal. The mouse is never captured, so the terminal selects text.
		openScreen: func(model tui.Model) error {
			_, err := tea.NewProgram(model, tea.WithAltScreen()).Run()

			return err
		},
	}))
}

// isTerminal tells a keyboard from a pipe or a file, without a package for terminals.
func isTerminal(file *os.File) bool {
	info, err := file.Stat()

	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
