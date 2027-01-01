// Omamori watches the access log of a web application and blocks clients that attack it, above all autonomous AI
// penetration testing agents.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
)

const usage = `Omamori blocks autonomous AI attackers before they get far. It reads the access log of your web app.

  omamori demo                 see it work on made-up traffic (start here)
  omamori check <log>...       look through an old log: who would have been blocked?
  omamori guard <log>...       watch a log that is being written; "-" reads standard input
                               practice mode: it blocks nobody until you add --block
  omamori trap                 make a trap page address for your site
  omamori status               who is blocked now
  omamori unblock <address>    let somebody in again ("all" for everybody)
  omamori version

Every command explains its settings with --help.
`

var stampedVersion string

func version() string {
	if stampedVersion != "" {
		return stampedVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}

	return "dev"
}

func main() {
	debug.SetGCPercent(25) // it runs all day beside the app, so little memory is worth more than speed
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errs io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return 0
	}
	var err error
	switch args[0] {
	case "demo":
		err = demo(args[1:], out, errs)
	case "check":
		err = check(args[1:], in, out, errs)
	case "guard":
		err = runGuard(args[1:], in, out, errs)
	case "trap":
		err = trap(args[1:], out, errs)
	case "status":
		err = status(args[1:], out, errs)
	case "unblock":
		err = unblock(args[1:], out, errs)
	case "version", "--version":
		fmt.Fprintln(out, "omamori", version())
	case "help", "--help", "-h":
		fmt.Fprint(out, usage)
	default:
		fmt.Fprintf(errs, "omamori: there is no command %q\n\n%s", args[0], usage)
		return 2
	}
	switch err {
	case nil:
		return 0
	case errUsage:
		return 2
	case errHelp:
		return 0
	}
	fmt.Fprintln(errs, "omamori:", err)

	return 1
}

// statePath is where the blocks and the trap addresses are kept.
func statePath() string {
	folder, err := os.UserConfigDir()
	if err != nil { // a service without a home
		folder = "/var/lib"
	}

	return filepath.Join(folder, "omamori", "guard.json")
}
