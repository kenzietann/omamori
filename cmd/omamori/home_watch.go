package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/kenzietann/omamori/internal/sensorwatch"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

func (b backend) prepareWatch(options tui.Options) (tui.Plan, error) {
	name, format := options.SensorFile, options.SensorFormat
	if !sensorwatch.ValidSource(name, format) {
		return tui.Plan{}, errors.New("choose a sensor format and enter a relative file path inside the target folder")
	}
	sensor := options.SensorName
	if sensor == "" {
		sensor, _ = os.Hostname()
	}
	if sensor == "" || len(sensor) > 128 {
		return tui.Plan{}, errors.New("enter a sensor name of at most 128 bytes")
	}
	summary := fmt.Sprintf("Follow %s as %s for sensor %s in the background. Start at the first line or resume from the saved checkpoint. New events and native sensor alerts will be searchable while you hunt.", name, format, sensor)
	plan, err := b.prepareStoreProgressPlan("Sensor watch", summary, true, func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		last := ""
		err := sensorwatch.Follow(ctx, db, b.config.Target, name, format, sensor, func(s sensorwatch.Status) {
			p := s.Cursor
			last = fmt.Sprintf("%s\nEvents %d · Alerts %d · Skipped %d · Duplicates %d\nFile line %d · Byte %d · Rotations/truncations %d · Possible gaps %d", s.State, p.Events, p.Alerts, p.Skipped, p.Duplicates, p.Line, p.Offset, p.Rotations, p.Gaps)
			if step != nil {
				step(last)
			}
		})
		return tui.Result{Report: last}, err
	})
	if err == nil {
		if cfg, e := b.nativeDatabase(); e == nil && cfg.Driver == "sqlite" {
			note := "The background AI monitor can triage medium or higher sensor alerts when its source policy and budget allow. Check AI monitor for the provider and findings."
			plan.Summary += "\n" + note
			plan.ConsentText = "Store sensor observations locally. " + note
		}
	}
	return plan, err
}
