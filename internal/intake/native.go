package intake

import (
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/event"
)

// NativeJournalFields uses the same SSH, sudo, account and cron recognizers as
// a syslog import. The caller supplies collector metadata from the journal;
// MESSAGE is always payload, even when an application logs a JSON object.
func NativeJournalFields(host, program, pid, message string) map[string]string {
	service := serviceName(program)
	text := strings.TrimSpace(strings.Map(dropControl, message))
	fields := map[string]string{
		event.Product: "linux", event.Host: limit(host, 255),
		event.Service: limit(service, maxNameRunes), event.Process: limit(program, maxNameRunes),
		event.Message: limit(text, maxValueRunes),
	}
	if pid != "" {
		fields[FieldPID] = limit(pid, 16)
	}
	programFields(service, text, fields)
	return fields
}

// NativeMacLine reads the NDJSON record emitted by the macOS unified log.
func NativeMacLine(line string) (map[string]string, time.Time, bool) {
	if !clean(line) {
		return nil, time.Time{}, false
	}
	return macOSJSON(line)
}
