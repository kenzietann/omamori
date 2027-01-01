package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/accesslog"
	"github.com/kenzietann/omamori/internal/block"
	"github.com/kenzietann/omamori/internal/detect"
	"github.com/kenzietann/omamori/internal/guard"
	"github.com/kenzietann/omamori/internal/judge"
)

var (
	errUsage = errors.New("usage")
	errHelp  = errors.New("help")
)

// many is a flag that can be given more than once.
type many []string

func (list *many) String() string { return strings.Join(*list, ", ") }

func (list *many) Set(value string) error {
	*list = append(*list, value)
	return nil
}

func flags(name, arguments string, errs io.Writer) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(errs)
	set.Usage = func() {
		fmt.Fprintf(errs, "usage: omamori %s [settings] %s\n", name, arguments)
		set.PrintDefaults()
	}

	return set
}

// parse takes settings before and after the other arguments.
func parse(set *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := set.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, errHelp
			}
			return nil, errUsage
		}
		if set.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, set.Arg(0)), set.Args()[1:]
	}
}

type common struct {
	state   string
	traps   many
	allow   many
	private bool
}

func (chosen *common) add(set *flag.FlagSet) {
	set.StringVar(&chosen.state, "state", statePath(), "`file` with the blocks and trap addresses")
	set.Var(&chosen.traps, "trap", "trap `path`, on top of those from \"omamori trap\" (can be repeated)")
	set.Var(&chosen.allow, "allow", "`address` or network that is never blocked (can be repeated)")
	set.BoolVar(&chosen.private, "block-private", false, "also act on private addresses such as 192.168.1.5, for a test at home")
}

func (chosen *common) rail() (block.Guardrail, error) {
	rail := block.Guardrail{Private: chosen.private}
	for _, text := range chosen.allow {
		client, err := client(text)
		if err != nil {
			return rail, err
		}
		rail.Allow = append(rail.Allow, client)
	}

	return rail, nil
}

func client(text string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked(), nil
	}
	address, ok := accesslog.ParseAddress(text)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%q is not an address", text)
	}

	return detect.Key(address), nil
}

func (chosen *common) allTraps() ([]string, error) {
	stored, err := (&block.List{Path: chosen.state}).Traps("")
	return append(stored, chosen.traps...), err
}

func check(args []string, in io.Reader, out, errs io.Writer) error {
	set := flags("check", "<log>...", errs)
	var chosen common
	chosen.add(set)
	paths, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		set.Usage()
		return errUsage
	}
	rail, err := chosen.rail()
	if err != nil {
		return err
	}
	traps, err := chosen.allTraps()
	if err != nil {
		return err
	}
	review := newReview(traps, rail)
	for _, path := range paths {
		from := in
		if path != "-" {
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			from = file
		}
		if err := review.read(from); err != nil {
			return err
		}
	}
	review.report(out)

	return nil
}

func runGuard(args []string, in io.Reader, out, errs io.Writer) error {
	set := flags("guard", "<log>... (or - for standard input)", errs)
	var chosen common
	chosen.add(set)
	with := set.String("block", "", "really block, with \"cloudflare\" or \"nginx\" (default: practice mode, blocks nobody)")
	duration := set.Duration("for", time.Hour, "how long the first block lasts; each further one is twice as long, up to 24h")
	limit := set.Int("max-blocks", 500, "the most blocks at one time")
	nginxFile := set.String("nginx-file", "", "with --block nginx: the `file` of deny lines that nginx includes")
	reload := set.String("nginx-reload", "", "with --block nginx: the `command` that makes nginx read the file again")
	ai := set.String("ai", "", "ask an AI about unclear clients: "+judge.Providers())
	model := set.String("ai-model", "", "the model (default for anthropic: claude-opus-5-6)")
	perDay := set.Int("ai-per-day", 50, "the most questions to the AI in one day")
	paths, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		set.Usage()
		return errUsage
	}
	if *duration < time.Minute || *duration > 24*time.Hour || *limit < 1 || *perDay < 0 {
		return errors.New("--for must be from 1m to 24h, and the limits must not be negative")
	}
	rail, err := chosen.rail()
	if err != nil {
		return err
	}
	traps, err := chosen.allTraps()
	if err != nil {
		return err
	}
	webhook := os.Getenv("OMAMORI_WEBHOOK")
	if webhook != "" {
		if parsed, err := url.Parse(webhook); err != nil || parsed.Scheme != "https" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "localhost" {
			return errors.New("OMAMORI_WEBHOOK must be an https address")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	list := &block.List{Path: chosen.state, Limit: *limit}
	running := &guard.Guard{
		Detector: detect.New(traps), Rail: rail, List: list, Live: *with != "", Duration: *duration,
		PerDay: *perDay, Webhook: webhook, Out: out, Now: time.Now,
	}
	if *with != "" {
		if list.Target, err = target(*with, *nginxFile, *reload); err != nil {
			return err
		}
		if cloudflare, ok := list.Target.(*block.Cloudflare); ok {
			if err := cloudflare.Check(ctx); err != nil {
				return fmt.Errorf("the token or the zone does not work: %w", err)
			}
		}
	}
	if *ai != "" {
		asker, err := judge.New(*ai, *model)
		if err != nil {
			return err
		}
		running.Judge = asker
		fmt.Fprintf(out, "AI judge: %s, at most %d questions a day. It gets cleaned paths, never addresses or query values.\n", asker.Name(), *perDay)
	}
	if running.Live {
		fmt.Fprintf(out, "Omamori is on guard and blocks with %s. Stop with Ctrl-C.\n", *with)
	} else {
		fmt.Fprintln(out, "Omamori is on guard in PRACTICE mode: it says who it would block, and blocks nobody. Stop with Ctrl-C.")
	}
	if len(traps) == 0 {
		fmt.Fprintln(out, "There is no trap page yet. \"omamori trap\" makes one; it is the surest way to catch an agent.")
	}

	lines, failures := make(chan string, 4096), make(chan error, len(paths))
	// Every file is opened before the work starts, so that a wrong name is an error and not a silence.
	for _, path := range paths {
		if path != "-" {
			if file, err := os.Open(path); err != nil {
				return err
			} else {
				file.Close()
			}
		}
	}
	var readers sync.WaitGroup
	for _, path := range paths {
		readers.Add(1)
		go func() {
			defer readers.Done()
			if path == "-" {
				failures <- guard.Lines(ctx, in, lines)
			} else {
				failures <- guard.Follow(ctx, path, time.Second, lines)
			}
		}()
	}
	go func() { readers.Wait(); close(lines) }()
	running.Run(ctx, lines)
	if ctx.Err() != nil {
		return nil // a read from standard input can hang, so nobody waits for it
	}
	for range paths {
		if err := <-failures; err != nil {
			return err
		}
	}

	return nil
}

func target(name, nginxFile, reload string) (block.Target, error) {
	switch name {
	case "cloudflare":
		return block.NewCloudflare(os.Getenv("CLOUDFLARE_API_TOKEN"), os.Getenv("CLOUDFLARE_ZONE_ID"))
	case "nginx":
		if nginxFile == "" {
			return nil, errors.New("--block nginx needs --nginx-file, such as /etc/nginx/omamori/deny.conf")
		}
		path, err := filepath.Abs(nginxFile)
		if err != nil {
			return nil, err
		}
		nginx := block.Nginx{File: path, Reload: reload}
		return nginx, nginx.Prepare()
	}

	return nil, errors.New("--block must be cloudflare or nginx")
}

func trap(args []string, out, errs io.Writer) error {
	set := flags("trap", "", errs)
	state := set.String("state", statePath(), "`file` with the blocks and trap addresses")
	if rest, err := parse(set, args); err != nil {
		return err
	} else if len(rest) > 0 {
		set.Usage()
		return errUsage
	}
	// It reads like something worth a look, and the end cannot be guessed.
	path := "/internal/export-" + strings.ToLower(rand.Text()[:10])
	if _, err := (&block.List{Path: *state}).Traps(path); err != nil {
		return err
	}
	fmt.Fprintf(out, `Your new trap page: %s

"omamori guard" and "omamori check" know it from now on (restart a guard that is running).
Now lead agents to it, and only agents:

1. Put this into the HTML of your start page. People do not see it, agents read it:

   <a href="%s" rel="nofollow" hidden>export</a>

2. Put this into robots.txt, so that honest search engines stay away:

   User-agent: *
   Disallow: %s

The page does not have to exist. Let your app answer it like any other address, without text for AI agents:
some agents look for such text and then know that it is a trap.
`, path, path, path)

	return nil
}

func status(args []string, out, errs io.Writer) error {
	set := flags("status", "", errs)
	state := set.String("state", statePath(), "`file` with the blocks and trap addresses")
	if _, err := parse(set, args); err != nil {
		return err
	}
	active, err := (&block.List{Path: *state}).Active()
	if err != nil {
		return err
	}
	if len(active) == 0 {
		fmt.Fprintln(out, "Nobody is blocked.")
		return nil
	}
	for _, entry := range active {
		fmt.Fprintf(out, "%s  until %s\n", block.Name(entry.Client), entry.Until.Local().Format("Jan 2 15:04"))
		for _, reason := range entry.Reasons {
			fmt.Fprintf(out, "    %s\n", reason)
		}
	}

	return nil
}

func unblock(args []string, out, errs io.Writer) error {
	set := flags("unblock", "<address>|all", errs)
	state := set.String("state", statePath(), "`file` with the blocks and trap addresses")
	with := set.String("block", "cloudflare", "what the guard blocks with: cloudflare or nginx")
	nginxFile := set.String("nginx-file", "", "as for the guard")
	reload := set.String("nginx-reload", "", "as for the guard")
	rest, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		set.Usage()
		return errUsage
	}
	list := &block.List{Path: *state}
	if list.Target, err = target(*with, *nginxFile, *reload); err != nil {
		return err
	}
	if rest[0] == "all" {
		count, err := list.RemoveAll(context.Background(), time.Now())
		fmt.Fprintf(out, "%d let in again.\n", count)
		return err
	}
	who, err := client(rest[0])
	if err != nil {
		return err
	}
	found, err := list.Remove(context.Background(), who, time.Now())
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%s is not blocked by Omamori", block.Name(who))
	}
	fmt.Fprintln(out, block.Name(who), "can come in again.")

	return nil
}
