package scanner

import (
	"reflect"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	cases := []struct {
		spec    string
		want    []int
		wantErr bool
	}{
		{"22", []int{22}, false},
		{"22,80,443", []int{22, 80, 443}, false},
		{"1-5", []int{1, 2, 3, 4, 5}, false},
		{"22,80,1000-1003", []int{22, 80, 1000, 1001, 1002, 1003}, false},
		{"80,22,80", []int{22, 80}, false}, // de-dupes and sorts
		{"", nil, true},
		{"0", nil, true},
		{"70000", nil, true},
		{"5-1", nil, true},
		{"abc", nil, true},
	}

	for _, c := range cases {
		got, err := ParsePortSpec(c.spec)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParsePortSpec(%q): expected error, got none", c.spec)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParsePortSpec(%q): unexpected error: %v", c.spec, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParsePortSpec(%q) = %v, want %v", c.spec, got, c.want)
		}
	}
}

func TestParsePortSpecTop100(t *testing.T) {
	got, err := ParsePortSpec("top100")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 100 {
		t.Errorf("top100 spec: got %d ports, want 100", len(got))
	}
}

func TestTopPorts(t *testing.T) {
	if got := TopPorts(10); len(got) != 10 {
		t.Errorf("TopPorts(10): got %d ports, want 10", len(got))
	}
	if got := TopPorts(0); len(got) != len(top100) {
		t.Errorf("TopPorts(0): got %d ports, want %d (full list)", len(got), len(top100))
	}
	if got := TopPorts(1000); len(got) != len(top100) {
		t.Errorf("TopPorts(1000): got %d ports, want %d (capped to full list)", len(got), len(top100))
	}
}
