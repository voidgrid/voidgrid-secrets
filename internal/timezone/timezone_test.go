package timezone

import "testing"

func TestEveryOfferedZoneLoads(t *testing.T) {
	names := Names()
	if len(names) < 400 || names[0] != Default {
		t.Fatalf("%d names starting %q", len(names), names[0])
	}
	for _, n := range names {
		if _, err := Load(n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, n := range []string{"", "Local", "Mars/Olympus", "../etc/passwd"} {
		if _, err := Load(n); err == nil {
			t.Errorf("%q should be refused", n)
		}
	}
}
