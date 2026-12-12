package microverse

import (
	"strconv"
	"testing"
)

// References never collide, and registration lag means the occasional
// older row carries a larger reference than the row above it.
func TestHRRefOrder(t *testing.T) {
	for _, day := range []string{hrGoldenDay, "2026-06-10", "2027-06-10", "2028-02-29"} {
		now := hrTestClock(day)()
		entries, _ := hrRegister(now, hrCurrentPayday(now))
		seen := map[string]bool{}
		asc, inv := 0, 0
		for i, e := range entries {
			if seen[e.ID] {
				t.Fatalf("%s: duplicate reference %s", day, e.ID)
			}
			seen[e.ID] = true
			if i == 0 {
				continue
			}
			prev, _ := strconv.Atoi(entries[i-1].ID)
			cur, _ := strconv.Atoi(e.ID)
			if cur < prev {
				asc++ // received-descending: older rows normally carry smaller references
			} else {
				inv++
			}
		}
		if inv > len(entries)/10 {
			t.Fatalf("%s: %d inversions is too many", day, inv)
		}
	}
}
