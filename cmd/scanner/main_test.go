package main

import (
	"reflect"
	"testing"

	"phpipam-scan-agent/internal/runner"
)

func TestParseModesDefaultsToBoth(t *testing.T) {
	got, err := parseModes(nil)
	if err != nil {
		t.Fatalf("parseModes() error = %v", err)
	}
	want := []runner.Mode{runner.ModeUpdate, runner.ModeDiscover}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseModes() = %v, want %v", got, want)
	}
}

func TestParseModesSupportsMultipleArgs(t *testing.T) {
	got, err := parseModes([]string{"update", "discover"})
	if err != nil {
		t.Fatalf("parseModes() error = %v", err)
	}
	want := []runner.Mode{runner.ModeUpdate, runner.ModeDiscover}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseModes() = %v, want %v", got, want)
	}
}

func TestParseModesSupportsCommaSeparated(t *testing.T) {
	got, err := parseModes([]string{"update,discover"})
	if err != nil {
		t.Fatalf("parseModes() error = %v", err)
	}
	want := []runner.Mode{runner.ModeUpdate, runner.ModeDiscover}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseModes() = %v, want %v", got, want)
	}
}

func TestParseModesRejectsInvalidValues(t *testing.T) {
	if _, err := parseModes([]string{"update,foo"}); err == nil {
		t.Fatal("parseModes() error = nil, want error")
	}
}
