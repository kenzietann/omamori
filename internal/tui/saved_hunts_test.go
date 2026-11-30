package tui

import "testing"

func TestSavedHuntFormOnlySubmitsVisibleFilters(t *testing.T) {
	m := Model{task: TaskSavedHunts}
	m.setField("savedName", "Named hypothesis")
	m.setField("huntPage", "2")
	if o := m.formOptions(); o.SavedMode != "list" || o.SavedName != "" || o.HuntPage != "2" {
		t.Fatalf("list: %+v", o)
	}
	m.setField("savedMode", "run")
	if o := m.formOptions(); o.SavedName != "Named hypothesis" || o.HuntPage != "2" {
		t.Fatalf("run: %+v", o)
	}
	m.setField("savedMode", "remove")
	if o := m.formOptions(); o.SavedName != "Named hypothesis" || o.HuntPage != "" {
		t.Fatalf("remove: %+v", o)
	}
}
