package main

import (
	"slices"
	"strings"
	"testing"
)

// TestEventOrderMatchesGroups tests that the table's row order names exactly
// the events the counter windows read, each once.
func TestEventOrderMatchesGroups(t *testing.T) {
	var counted []string
	for _, g := range groups {
		counted = append(counted, strings.Split(g, ",")...)
	}
	for _, ev := range counted {
		if !slices.Contains(eventOrder, ev) {
			t.Errorf("%s is counted but has no row in eventOrder", ev)
		}
	}
	for _, ev := range eventOrder {
		if n := countOf(counted, ev); n != 1 {
			t.Errorf("%s has a row but is counted %d times", ev, n)
		}
	}
	if len(counted) != len(eventOrder) {
		t.Errorf("%d events counted, %d rows", len(counted), len(eventOrder))
	}
}

func countOf(list []string, s string) int {
	n := 0
	for _, x := range list {
		if x == s {
			n++
		}
	}
	return n
}

// TestSymbolRowsFillBothShares tests that a symbol in one event's top n
// shows its share of the other event, and that a symbol missing from an
// event's list prints as "-" rather than as zero.
func TestSymbolRowsFillBothShares(t *testing.T) {
	m := &measurement{
		events:   map[string]float64{"cycles": 1000, "instructions": 2000},
		cyclesBy: []symShare{{"a", 50}, {"b", 30}, {"c", 10}},
		insnsBy:  []symShare{{"d", 40}, {"a", 20}, {"c", 15}},
	}
	got := symbolRows(m, 1)
	want := [][]string{
		{"`a`", "500", "50.0%", "400", "20.0%"},
		{"`d`", "-", "-", "800", "40.0%"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestDirLabel tests that a rate's directory name is one path element.
func TestDirLabel(t *testing.T) {
	for rate, want := range map[float64]string{0: "unlimited", 3400: "3400mbit"} {
		if got := dirLabel(rate); got != want || strings.Contains(got, "/") {
			t.Errorf("dirLabel(%v) = %q, want %q", rate, got, want)
		}
	}
}
