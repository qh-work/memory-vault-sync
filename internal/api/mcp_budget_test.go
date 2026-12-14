package api

import (
	"testing"
	"time"
)

func TestMCPCallBudget(t *testing.T) {
	var b callBudget
	start := time.Unix(1, 0)
	for range 128 {
		if !b.take(start) {
			t.Fatal("initial burst")
		}
	}
	if b.take(start) || b.take(start.Add(10*time.Millisecond-time.Nanosecond)) {
		t.Fatal("exceeded burst")
	}
	now := start.Add(10 * time.Millisecond)
	if !b.take(now) || b.take(now) {
		t.Fatal("one call should be available")
	}
	for range 128 {
		if !b.take(start.Add(time.Hour)) {
			t.Fatal("stalled after idle period")
		}
	}
	if b.take(start.Add(time.Hour)) {
		t.Fatal("unbounded credit")
	}
}
