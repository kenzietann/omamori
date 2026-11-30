package intake

import (
	"github.com/kenzietann/omamori/internal/event"
	"time"
)

// SensorLine uses the same schema recognition as batch intake, retaining the caller's file position.
func SensorLine(format, ref, line string) (event.Event, bool) {
	if (format != FormatSuricata && format != FormatWazuh) || len(line) > maxLineBytes || !clean(line) {
		return event.Event{}, false
	}
	fields, at, source, ok := jsonObjectParser(Options{Format: format, Location: time.UTC})(line, time.Time{})
	if !ok || source != format || at.Year() < 1678 || at.Year() > 2261 {
		return event.Event{}, false
	}
	return event.Event{Time: at, Source: source, Ref: ref, Fields: fields}, true
}
