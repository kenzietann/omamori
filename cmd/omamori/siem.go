package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/store"
)

const siemHelp = `omamori siem — native host collection and detection

  install | status | start | stop | uninstall [--scope user|system] [--db /absolute/path]
  ai-status | inbox [--db path]    show continuous AI health, coverage and recent findings
  discover                         inspect the native source and access from this account
  collect [--db /absolute/path]     run the collector in the foreground (used by the OS service)
  collect --once [--db path]        process one bounded batch and print the checkpoint summary
  retention [status|preview|enable|disable] [--keep 24h]   manage automatic host retention
  prune --older-than 30d [--apply] [--db path]   preview or apply local native evidence retention
  events | alerts [--db path]       show the latest native observations or rule matches

Open omamori ui → Host SIEM for setup and inspection without selecting an evidence folder.
`

func runSIEM(args []string, env environment) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(env.stdout, siemHelp)
		return exitOK
	}
	switch args[0] {
	case "retention":
		return runSIEMRetention(args[1:], env)
	case "prune":
		return runSIEMPrune(args[1:], env)
	case "collect", "discover", "events", "alerts", "ai-status", "inbox":
	default:
		return runSIEMLifecycle(args, env)
	}
	action := args[0]
	f := flag.NewFlagSet("siem "+action, flag.ContinueOnError)
	f.SetOutput(env.stderr)
	var dbPath string
	var once bool
	if action != "discover" {
		f.StringVar(&dbPath, "db", "", "SQLite store")
	}
	if action == "collect" {
		f.BoolVar(&once, "once", false, "consume one bounded source batch")
	}
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil || f.NArg() != 0 {
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if action == "discover" {
		src := hostsource.Discover(ctx)
		fmt.Fprintf(env.stdout, "%s · %s\n%s\n", src.Name, src.State, src.Detail)
		if src.State == "unavailable" {
			return exitFailed
		}
		return exitOK
	}
	b := backend{env: env}
	cfg, err := b.nativeDatabase()
	if dbPath != "" {
		cfg, err = (storageFlags{path: dbPath}).config(environment{home: env.home})
	}
	if err == nil {
		if action == "collect" {
			var host string
			host, err = os.Hostname()
			if err == nil {
				err = hostsiem.Collect(ctx, cfg, host, once, func(state store.HostState) {
					fmt.Fprintln(env.stdout, hostsiem.Summary(state))
					if state.State == "paused" {
						fmt.Fprintln(env.stdout, state.Detail)
					}
				})
			}
		} else {
			var result string
			if action == "ai-status" || action == "inbox" {
				result, err = b.monitorText(ctx, cfg, action == "inbox")
			} else {
				result, err = b.nativeRows(ctx, cfg, action)
			}
			if err == nil {
				fmt.Fprint(env.stdout, result)
			}
		}
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(env.stderr, "omamori:", err)
		return exitFailed
	}
	return exitOK
}
