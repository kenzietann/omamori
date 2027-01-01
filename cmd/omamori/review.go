package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/kenzietann/omamori/internal/accesslog"
	"github.com/kenzietann/omamori/internal/block"
	"github.com/kenzietann/omamori/internal/detect"
	"github.com/kenzietann/omamori/internal/guard"
)

// review goes through a log that is already written.
type review struct {
	detector *detect.Detector
	rail     block.Guardrail

	requests, unread, protected int
	why                         string
	counts                      map[netip.Prefix]int
	caught                      map[netip.Prefix]catch
	unclear                     map[netip.Prefix]detect.Finding
}

type catch struct {
	finding detect.Finding
	after   int // requests until the block
}

func newReview(traps []string, rail block.Guardrail) *review {
	return &review{
		detector: detect.New(traps), rail: rail,
		counts: map[netip.Prefix]int{}, caught: map[netip.Prefix]catch{}, unclear: map[netip.Prefix]detect.Finding{},
	}
}

func (review *review) read(from io.Reader) error {
	lines, failure := make(chan string, 256), make(chan error, 1)
	go func() {
		failure <- guard.Lines(context.Background(), from, lines)
		close(lines)
	}()
	for line := range lines {
		review.add(line)
	}

	return <-failure
}

func (review *review) add(line string) {
	request, ok := accesslog.Parse(line)
	if !ok {
		review.unread++
		return
	}
	if request.Time.IsZero() {
		request.Time = time.Now()
	}
	review.requests++
	client := detect.Key(request.Address)
	if why := review.rail.Protects(client); why != "" {
		review.protected++
		review.why = why
		return
	}
	review.counts[client]++
	if _, done := review.caught[client]; done {
		return
	}
	finding := review.detector.Add(request)
	switch {
	case finding == nil:
	case finding.Score >= detect.BlockAt:
		review.caught[client] = catch{*finding, review.counts[client]}
		delete(review.unclear, client)
		review.detector.Forget(client)
	case finding.Score >= detect.ReviewAt:
		review.unclear[client] = *finding
	}
}

func (review *review) report(out io.Writer) {
	fmt.Fprintf(out, "Read %d requests of %d clients.", review.requests, len(review.counts))
	if review.unread > 0 {
		fmt.Fprintf(out, " %d lines are not requests and were left out.", review.unread)
	}
	fmt.Fprintln(out)
	if review.requests == 0 {
		fmt.Fprintln(out, "There is no request in it, so this says nothing about attacks. Is it an access log?")
		return
	}
	if review.protected > 0 {
		fmt.Fprintf(out, "%d requests were not judged, because their address is never blocked: %s.\n", review.protected, review.why)
	}

	clients := make([]netip.Prefix, 0, len(review.caught))
	for client := range review.caught {
		clients = append(clients, client)
	}
	slices.SortFunc(clients, func(a, b netip.Prefix) int {
		return cmp.Or(review.caught[a].finding.Time.Compare(review.caught[b].finding.Time), a.Addr().Compare(b.Addr()))
	})
	fmt.Fprintf(out, "\nWould be blocked: %d\n", len(clients))
	for _, client := range clients {
		caught := review.caught[client]
		fmt.Fprintf(out, "\n  %s  at %s, at request %d of %d\n", block.Name(client), caught.finding.Time.Format("Jan 2 15:04:05"), caught.after, review.counts[client])
		for _, reason := range guard.Reasons(caught.finding) {
			fmt.Fprintf(out, "      %s\n", reason)
		}
	}

	if len(review.unclear) > 0 {
		unclear := make([]netip.Prefix, 0, len(review.unclear))
		for client := range review.unclear {
			unclear = append(unclear, client)
		}
		slices.SortFunc(unclear, func(a, b netip.Prefix) int {
			return cmp.Or(cmp.Compare(review.unclear[b].Score, review.unclear[a].Score), a.Addr().Compare(b.Addr()))
		})
		fmt.Fprintf(out, "\nUnclear, would only be watched: %d\n", len(unclear))
		for at, client := range unclear {
			if at == 20 {
				fmt.Fprintf(out, "  and %d more\n", len(unclear)-at)
				break
			}
			fmt.Fprintf(out, "  %s  %d points: %s\n", block.Name(client), review.unclear[client].Score, review.unclear[client].Signals[0].Detail)
		}
	}
}
