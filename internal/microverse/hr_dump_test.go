package microverse

import (
	"testing"
	"time"
)

func TestHRBankHolidays(t *testing.T) {
	for _, tc := range []struct {
		day  string
		want bool
		note string
	}{
		{"2026-01-01", true, "New Year"},
		{"2026-04-03", true, "Good Friday 2026"},
		{"2026-04-06", true, "Easter Monday 2026"},
		{"2026-05-04", true, "early May"},
		{"2026-05-25", true, "spring bank"},
		{"2026-08-31", true, "summer bank"},
		{"2026-12-25", true, "Christmas"},
		{"2026-12-26", true, "Boxing Day (Saturday)"},
		{"2026-12-28", false, "Monday after Boxing Day (substitute day not modelled)"},
		{"2026-04-05", false, "Easter Sunday (already weekend)"},
		{"2026-05-26", false, "ordinary Tuesday"},
		{"2027-03-26", true, "Good Friday 2027"},
		{"2027-03-29", true, "Easter Monday 2027"},
		{"2028-04-14", true, "Good Friday 2028"},
	} {
		d, _ := time.Parse("2006-01-02", tc.day)
		if got := hrIsBankHoliday(d); got != tc.want {
			t.Errorf("%s (%s): bank holiday = %v, want %v", tc.day, tc.note, got, tc.want)
		}
	}
}
