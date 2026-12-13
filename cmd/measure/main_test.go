package main

import (
	"testing"
	"time"
)

func TestMeasurementPaths(t *testing.T) {
	for _, tc := range []struct {
		mode                               string
		records, relays, routers, contacts int
	}{
		{"fsynced_memory", 12, 0, 0, 0},
		{"direct_tls", 0, 0, 0, 0},
		{"mailbox_tls", 0, 2, 0, 0},
		{"routed_tls", 0, 0, 10, 0},
		{"shared_mailbox_tls", 0, 0, 0, 12},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			r := report{Agents: 4, Workers: 2, Failed: map[string]int{}}
			if err := run(&r, tc.records, 2, tc.relays, tc.routers, 0, 2, 3, tc.contacts, 3, 0, false); err != nil {
				t.Fatal(err)
			}
			if r.Mode != tc.mode || r.Complete == 0 || r.Complete != r.Expected || len(r.Failed) != 0 || r.FileBytes == 0 {
				t.Fatalf("incomplete measurement %+v", r)
			}
		})
	}
}
func TestLatencyNearestRank(t *testing.T) {
	var samples []time.Duration
	for i := 100; i > 0; i-- {
		samples = append(samples, time.Duration(i)*time.Millisecond)
	}
	if got := latency(samples); got != (stats{100, 50, 95, 99}) {
		t.Fatal(got)
	}
}
