package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/hostservice"
)

const usageSIEMLifecycle = `usage: omamori siem install|status|start|stop|uninstall [--scope auto|user|system] [--db /path/to/omamori.db]
       omamori siem collect --db /path/to/omamori.db

Setup in the terminal: omamori ui
user scope starts at login. system scope starts at boot and needs administrator access for changes.
stop disables automatic startup; start enables it again. uninstall preserves saved evidence.
Install again with an updated Omamori executable to upgrade the managed collector.`

func runSIEMLifecycle(args []string, env environment) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(env.stdout, usageSIEMLifecycle)
		return exitOK
	}
	action := args[0]
	switch action {
	case "install", "status", "start", "stop", "uninstall":
	default:
		fmt.Fprintln(env.stderr, usageSIEMLifecycle)
		return exitUsage
	}
	flags := flag.NewFlagSet("siem "+action, flag.ContinueOnError)
	flags.SetOutput(env.stderr)
	scope := flags.String("scope", "auto", "automatic, user or system service scope")
	database := flags.String("db", "", "absolute SQLite database file")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(env.stdout, usageSIEMLifecycle)
		return exitOK
	} else if err != nil || flags.NArg() != 0 {
		fmt.Fprintln(env.stderr, usageSIEMLifecycle)
		return exitUsage
	}
	if *database == "" && action == "install" && env.lookupEnv != nil {
		driver := strings.ToLower(strings.TrimSpace(env.lookupEnv("OMAMORI_DB_DRIVER")))
		if driver != "" && driver != "sqlite" {
			fmt.Fprintln(env.stderr, "omamori: the native service needs a local SQLite database. Choose it explicitly with --db /absolute/path.")
			return exitFailed
		}
		*database = env.lookupEnv("OMAMORI_DB_DSN")
		if *database == "" && env.managedDatabase != nil {
			*database, _ = env.managedDatabase()
		}
	}
	if *scope == "auto" {
		lookup := *database
		if lookup == "" && env.lookupEnv != nil && env.lookupEnv("OMAMORI_DB_DRIVER") != "postgres" && env.lookupEnv("OMAMORI_DB_DRIVER") != "mariadb" {
			lookup = env.lookupEnv("OMAMORI_DB_DSN")
		}
		if lookup == "" {
			lookup, _ = hostservice.InstalledDatabase()
		}
		*scope, _ = hostservice.InstalledScope(lookup)
		if *scope == "" {
			if os.Geteuid() == 0 {
				*scope = "system"
			} else {
				*scope = "user"
			}
		}
	}
	m, err := hostservice.New(*scope, *database)
	if err != nil {
		fmt.Fprintln(env.stderr, "omamori:", err)
		return exitFailed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if action != "status" {
		fmt.Fprintf(env.stdout, "Collector %s · %s scope · %s\n", action, *scope, m.Layout.StartMode)
		if err := m.Apply(ctx, action, func(s string) { fmt.Fprintln(env.stdout, s) }); err != nil {
			fmt.Fprintln(env.stderr, "omamori:", err)
			return exitFailed
		}
	}
	status, err := m.Status(ctx)
	if err != nil {
		fmt.Fprintln(env.stderr, "omamori:", err)
		return exitFailed
	}
	fmt.Fprintf(env.stdout, "Service: %s\nAutomatic startup: %t (%s)\nAccount: %s\nDatabase: %s\nDefinition: %s\n", status.State, status.Enabled, status.StartMode, status.Owner, status.Database, m.Layout.Unit)
	if status.Detail != "" {
		fmt.Fprintln(env.stdout, "Details:", status.Detail)
	}
	return exitOK
}
