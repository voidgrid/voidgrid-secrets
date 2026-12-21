// Package timezone is the set of time zones the web UI offers. The zone
// data is built into the binary, so it works in images without tzdata.
package timezone

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // zone rules for hosts and images that have none
)

// Default is the zone used until one is chosen.
const Default = "UTC"

// zones.txt is UTC followed by the names in the tz database's zone.tab.
//
//go:embed zones.txt
var list string

var names = strings.Fields(list)

// Names returns the offered zone names, UTC first.
func Names() []string { return slices.Clone(names) }

// Load returns the named zone, which must be one of Names.
func Load(name string) (*time.Location, error) {
	if !slices.Contains(names, name) {
		return nil, fmt.Errorf("timezone: unknown time zone %q", name)
	}
	return time.LoadLocation(name)
}
