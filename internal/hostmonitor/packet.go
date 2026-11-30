package hostmonitor

import (
	"errors"
	"slices"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/outbound"
)

// Preflight the actual guarded packet before reserving a paid generation.
// Some otherwise valid records expose no usable native fields. Large output
// reservations can also reduce available input space; thin the sample first.
func fitForDispatch(workspace string, original sample, tokens int) (sample, error) {
	current := original
	for len(current.fresh) > 0 {
		preview := aiwatch.PreviewWindow
		if current.workflow {
			preview = aiwatch.PreviewWorkflowWindow
		}
		_, err := preview(workspace, current.events, tokens, current.population, current.similar)
		if err == nil {
			return current, nil
		}
		if !errors.Is(err, aiwatch.ErrWindow) && !errors.Is(err, outbound.ErrUnsafeRequest) {
			return sample{}, err
		}
		if len(current.events) <= 1 {
			break
		}
		current = thinSample(current)
	}
	return sample{}, aiwatch.ErrWindow
}

// Keep the most important signal and its related evidence first. At least one
// new observation must survive even when the rest of the packet is overlap.
func thinSample(current sample) sample {
	target := (len(current.events) + 1) / 2
	chosen := map[string]bool{}
	next := sample{workflow: current.workflow, population: current.population, similar: map[string]int{}, fresh: map[string]bool{}}
	if target == 0 {
		return next
	}
	for _, id := range current.priority {
		if current.fresh[id] {
			chosen[id] = true
			break
		}
	}
	if len(chosen) == 0 {
		for i := len(current.events) - 1; i >= 0; i-- {
			id := current.events[i].ID
			if current.fresh[id] {
				chosen[id] = true
				break
			}
		}
	}
	for _, id := range current.priority {
		if len(chosen) >= target {
			break
		}
		chosen[id] = true
	}
	for i := (len(current.events) - 1) % 2; i < len(current.events) && len(chosen) < target; i += 2 {
		chosen[current.events[i].ID] = true
	}
	for _, e := range current.events {
		if len(chosen) >= target {
			break
		}
		chosen[e.ID] = true
	}
	for _, e := range current.events {
		if !chosen[e.ID] {
			continue
		}
		next.events = append(next.events, e)
		if current.fresh[e.ID] {
			next.fresh[e.ID] = true
		}
		next.similar[e.ID] = current.similar[e.ID]
	}
	next.priority = slices.DeleteFunc(slices.Clone(current.priority), func(id string) bool { return !chosen[id] })
	return next
}
