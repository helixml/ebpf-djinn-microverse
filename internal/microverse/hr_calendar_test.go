package microverse

import (
	"strings"
	"testing"
)

// The payroll calendar holds everywhere: activity on business days only, the
// cut-off respected, approvals always before the pay date they feed, and the
// paid/open split matching the current period.
func TestHRCalendarInvariants(t *testing.T) {
	for _, day := range []string{"2026-12-12", "2026-12-19", "2027-02-10", "2027-07-15", "2027-11-30", "2028-03-14", "2028-08-08", "2029-01-02"} {
		now := hrTestClock(day)()
		payday := hrCurrentPayday(now)
		entries, _ := hrRegister(now, payday)
		for _, e := range entries {
			if !hrIsBusinessDay(e.Logged) {
				t.Errorf("%s: HR-%s received on %s", day, e.ID, e.Logged.Weekday())
			}
			if hrBusinessDays(e.Logged, e.Pay) < hrCutOffDays {
				t.Errorf("%s: HR-%s received inside the cut-off (pay %s)", day, e.ID, e.Pay)
			}
			approved := hrAddBusinessDays(e.Logged, e.ApproveDays)
			if hrBusinessDays(approved, e.Pay) < 1 {
				t.Errorf("%s: HR-%s approved %s not before pay run %s", day, e.ID, approved, e.Pay)
			}
			if fate := e.WithdrawDays; fate > 0 || e.RejectDays > 0 {
				if e.RejectDays > 0 {
					fate = e.RejectDays
				}
				end := "Withdrawn"
				if e.RejectDays > 0 {
					end = "Rejected"
				}
				if e.PendingDays >= fate || fate >= e.ApproveDays {
					t.Errorf("%s: HR-%s ends at %d not between pending %d and approve %d", day, e.ID, fate, e.PendingDays, e.ApproveDays)
				}
				switch {
				case e.Status == end:
					if hrBusinessDays(e.Logged, now) < fate {
						t.Errorf("%s: HR-%s became %s before its date", day, e.ID, end)
					}
				case e.Pay.Before(payday):
					t.Errorf("%s: closed HR-%s with %s fate is %s, not %s", day, e.ID, end, e.Status, end)
				case e.Status != "Pending review" && e.Status != "Awaiting manager":
					t.Errorf("%s: open HR-%s before its %s date is %s", day, e.ID, end, e.Status)
				}
				continue
			}
			if e.Status == "Paid" != e.Pay.Before(payday) {
				t.Errorf("%s: HR-%s status %s does not match pay %s vs current %s", day, e.ID, e.Status, e.Pay, payday)
			}
			if e.Pay.Equal(payday) && e.Status == "Paid" {
				t.Errorf("%s: open HR-%s already paid", day, e.ID)
			}
			if !e.Pay.Equal(payday) && e.Logged.After(now) {
				t.Errorf("%s: closed HR-%s logged after now", day, e.ID)
			}
		}
	}
}

// Seasonal work is only ever received in its season.
func TestHRSeasons(t *testing.T) {
	for _, day := range []string{"2026-06-10", "2026-08-12", "2026-10-14", "2026-12-12", "2027-02-09", "2027-04-13", "2027-06-15", "2027-08-17", "2027-10-19", "2027-12-14", "2028-02-08"} {
		now := hrTestClock(day)()
		entries, _ := hrRegister(now, hrCurrentPayday(now))
		for _, e := range entries {
			m := int(e.Logged.Month())
			for marker, months := range map[string]map[int]bool{
				"Snow gritting":      {11: true, 12: true, 1: true, 2: true},
				"Summer shutdown":    {6: true, 7: true},
				"Year-end stocktake": {3: true, 4: true},
			} {
				if strings.Contains(e.ChangeDetail, marker) && !months[m] {
					t.Errorf("%s: HR-%s (%s) received in month %d", day, e.ID, marker, m)
				}
			}
		}
	}
}
