package toolreview

import (
	"context"
	"fmt"
	"time"

	"github.com/kenzietann/omamori/internal/indicators"
)

func (r *Report) indicatorFeed(ctx context.Context, kind string, data []byte, now, cutoff time.Time) error {
	feed, err := indicators.ParseFeed(ctx, kind, data, cutoff)
	if err != nil {
		return err
	}
	for _, item := range feed.Items {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := map[string]string{"observable_type": item.Kind, "observable_value": item.Value, "intel_source": item.Source, "intel_id": item.ID, "status_at_review": item.State(now)}
		if item.Direction != "" {
			fields["match_field"] = item.Direction
		}
		if !cutoff.IsZero() {
			fields["local_cutoff"] = cutoff.UTC().Format(time.RFC3339Nano)
		}
		switch item.Kind {
		case indicators.TypeSHA256:
			fields["sha256"] = item.Value
		case indicators.TypeIP:
			fields["address"] = item.Value
		case indicators.TypeDomain:
			fields["domain"] = item.Value
		}
		for key, dt := range map[string]time.Time{"valid_from": item.From, "expires": item.Until, "source_expires": item.SourceUntil, "source_modified": item.Modified} {
			if !dt.IsZero() {
				fields[key] = dt.UTC().Format(time.RFC3339Nano)
			}
		}
		if err := r.add(Row{Ref: item.Ref, Fields: fields}); err != nil {
			return err
		}
	}
	active, inactive := feed.Counts(now)
	r.Partial = feed.Unsupported > 0
	r.Summary = fmt.Sprintf("%d active indicator records, %d inactive at review time. %d unsupported, %d older or duplicate revisions. Supply this file as the indicator list in Detect or Forensics to match eligible observables.", active, inactive, feed.Unsupported, feed.Superseded)
	return nil
}
