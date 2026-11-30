package tui

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	requestStep = regexp.MustCompile(`^sending request (\d+) to (.+)$`)
	answerStep  = regexp.MustCompile(`^answer received \(step \d+, (\d+) tokens used in total\)$`)
)

type progress struct {
	requests        int
	tokens          int
	provider        string
	maxRequests     int
	maxTokens       int
	download        bool
	received, total int64
	receiving       bool
}

// read takes one step text. It returns true when the text only moves the live line and is not worth
// a printed line. Any text that is not known is printed, so a new kind of step is never hidden.
func (current *progress) read(text string) bool {
	if match := requestStep.FindStringSubmatch(text); match != nil {
		current.requests, _ = strconv.Atoi(match[1])
		current.provider = match[2]

		return true
	}
	if match := answerStep.FindStringSubmatch(text); match != nil {
		current.tokens, _ = strconv.Atoi(match[1])

		return true
	}

	return text == "run started" || text == "run finished: finished"
}

func (current progress) percent() int {
	share := 0
	if current.maxRequests > 0 {
		share = current.requests * 100 / current.maxRequests
	}
	if current.maxTokens > 0 {
		share = max(share, current.tokens*100/current.maxTokens)
	}

	return min(max(share, 0), 100)
}

const barWidth = 12

func progressBar(percent int) string {
	filled := (percent*barWidth + 99) / 100

	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled) + "]"
}

func (current progress) summary() string {
	if current.requests == 0 {
		return "starting"
	}

	text := "request " + strconv.Itoa(current.requests)
	if current.maxRequests > 0 {
		text += " of up to " + strconv.Itoa(current.maxRequests)
	}
	text += " · " + grouped(current.tokens) + " tokens"
	if current.provider != "" {
		text += " · " + current.provider
	}

	return text
}

func grouped(number int) string {
	digits := strconv.Itoa(number)
	var out strings.Builder
	for index, digit := range digits {
		if index > 0 && (len(digits)-index)%3 == 0 {
			out.WriteByte(',')
		}
		out.WriteRune(digit)
	}

	return out.String()
}

// DownloadStep carries a measurement through the same stream as other runner steps.
// Only a download plan interprets these messages as transfer updates.
func DownloadStep(received, total int64) string {
	return fmt.Sprintf("download-bytes %d %d", received, total)
}

func (current *progress) readTransfer(text string) bool {
	if !current.download {
		return false
	}
	rest, ok := strings.CutPrefix(text, "download-bytes ")
	if !ok {
		return false
	}
	r, t, ok := strings.Cut(rest, " ")
	received, errRead := strconv.ParseInt(r, 10, 64)
	total, errTotal := strconv.ParseInt(t, 10, 64)
	if !ok || errRead != nil || errTotal != nil || received < 0 || total < -1 {
		return false
	}
	current.received, current.total, current.receiving = received, total, true
	return true
}

func (current progress) transferText() string {
	if !current.receiving {
		return "Connecting to CISA’s mirror…"
	}
	if current.total <= 0 {
		return "Downloading  " + byteCount(current.received) + " received"
	}
	percent := min(int(float64(current.received)/float64(current.total)*100), 100)
	return fmt.Sprintf("Downloading  %d%% %s  %s / %s", percent, progressBar(percent), byteCount(current.received), byteCount(current.total))
}

func byteCount(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
