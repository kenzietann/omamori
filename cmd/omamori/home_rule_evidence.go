package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/intake"
	"github.com/kenzietann/omamori/internal/ruledraft"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const nativeDraftContext = 512

type draftEvidence struct {
	events          []event.Event
	examples, paths []string
	options         intake.Options
	scope           string
}

func (b backend) ruleEvidence(ctx context.Context, setup tui.Setup, options intake.Options) (draftEvidence, error) {
	s := draftEvidence{options: options, examples: splitExamples(setup.Rule.Examples)}
	if setup.Options.NativeRule {
		s.options.Format = intake.FormatAuto
		return b.nativeRuleEvidence(ctx, s)
	}
	if b.config.Target == "" {
		return s, errors.New("choose native host events or an evidence folder for the rule draft")
	}
	machines, known, err := b.homeLists(ctx, setup.Options)
	if err != nil {
		return s, err
	}
	s.options.Assets, s.options.Indicators = machines, known
	s.paths = []string{b.config.Target}
	read, err := intake.ReadContext(ctx, s.paths, s.options)
	if err != nil {
		return s, err
	}
	if len(read.Events) == 0 {
		return s, errors.New("no recognized logs were found in this folder. Choose the log format on the form")
	}
	s.events = read.Events
	s.scope = fmt.Sprintf("%d events of %d files", len(s.events), len(read.Files))
	return s, nil
}

func isNativeEventID(text string) bool {
	if len(text) != 64 {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

func (b backend) nativeRuleEvidence(ctx context.Context, s draftEvidence) (draftEvidence, error) {
	if n := len(s.examples); n == 0 || n > ruledraft.MaxExamples {
		return s, fmt.Errorf("enter 1 to %d native example event IDs from Hunts or Recent host events", ruledraft.MaxExamples)
	}
	cfg, err := b.nativeDatabase()
	if err != nil {
		return s, err
	}
	if _, err := os.Stat(cfg.DSN); errors.Is(err, os.ErrNotExist) {
		return s, errors.New(nativeEmpty)
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if err != nil {
		return s, err
	}
	defer db.Close()
	runID, err := b.nativeRunID()
	if err != nil {
		return s, err
	}
	recent, err := db.SearchEvents(ctx, store.Query{RunID: runID, Limit: nativeDraftContext})
	if err != nil {
		return s, err
	}
	if len(recent) == 0 {
		return s, errors.New(nativeEmpty)
	}

	// Match immutable IDs from this host only. Display references are a shorthand
	// within the recent sample and must be unique. Older examples remain usable
	// by their exact ID, even when newer evidence has arrived since the hunt.
	byID := make(map[string]bool, len(recent))
	byRef := make(map[string][]string, len(recent))
	add := func(e store.Event) {
		s.events = append(s.events, event.Event{Time: e.Time, Source: e.Source, Ref: e.ID, Fields: e.Fields})
		byID[e.ID] = true
		byRef[e.Ref] = append(byRef[e.Ref], e.ID)
	}
	for _, e := range recent {
		add(e)
	}
	for j, key := range s.examples {
		if isNativeEventID(key) {
			key = strings.ToLower(key)
			s.examples[j] = key
		}
		if byID[key] {
			continue
		}
		if ids := byRef[key]; len(ids) == 1 {
			s.examples[j] = ids[0]
			continue
		}
		if !isNativeEventID(key) {
			return s, fmt.Errorf("example %d needs an event ID from this host or one unique source reference among its latest %d events", j+1, nativeDraftContext)
		}
		e, err := db.GetEvent(ctx, runID, key)
		if errors.Is(err, store.ErrNotFound) {
			return s, fmt.Errorf("example %d was not found in this host collector's evidence; copy the event ID from a native event row", j+1)
		}
		if err != nil {
			return s, err
		}
		add(e)
	}
	s.paths = []string{cfg.DSN}
	s.scope = fmt.Sprintf("a snapshot of the newest %d native host events and %d additional selected examples", len(recent), len(s.events)-len(recent))
	return s, nil
}
