package microverse

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Amounts derive from the instruction text: explicit figures literally,
// hours and days from the employee's stable pay band.
func TestHRAmount(t *testing.T) {
	for _, tc := range []struct {
		detail    string
		payrollID string
		want      string
	}{
		{"Client site mileage, GBP 71.80", "13097", "71.80"},
		{"Territory mileage overpayment, GBP 19.05", "14348", "-19.05"},
		{"Additional statutory paternity pay, 2 weeks at the statutory rate", "13424", "374.36"},
		{"Shared parental leave, 6 weeks at statutory rate", "09603", "1123.08"},
		{"Reimburse ACCA membership, GBP 164", "08662", "164.00"},
		{"Quarterly commission reconciliation, additional GBP 269", "08210", "269.00"},
		{"Weekend duty rota, 3 rotations at GBP 150 per rotation", "10104", "450.00"},
		{"Out-of-hours callout rota, 6 callouts at GBP 45 per callout", "10713", "270.00"},
		{"Night shift supplement for 7 shifts at GBP 22 per shift", "07758", "154.00"},
		{"Out-of-hours incident standby, 2 weekends at GBP 160 per weekend", "14239", "320.00"},
		{"Duty rota cover, 3 weekday shifts at GBP 96 per shift", "09771", "288.00"},
		{"Weekday duty rota, 3 shifts at GBP 96 per shift", "09771", "288.00"},
		{"2 weekend rotations at GBP 135 per rotation", "10104", "270.00"},
		{"Payment in lieu of 5 days untaken leave", "10987", "645.00"}, // 5 days at the 129.00 band
		{"Move to 0.8 FTE following flexible working review", "08112", ""},
		{"Increase weekly hours from 30 to 35", "11307", ""},
		{"30 hours across four days", "11307", ""},
		{"Extend apprenticeship contract by 12 months", "11549", ""},
	} {
		if got := hrAmount(tc.detail, tc.payrollID); got != tc.want {
			t.Errorf("hrAmount(%q, %s) = %q, want %q", tc.detail, tc.payrollID, got, tc.want)
		}
	}
	// Hours are priced from a band that is stable per payroll ID.
	a := hrAmountPence("Stocktake cover, 8 hours at time and a half", "11414")
	b := hrAmountPence("Stocktake cover, 8 hours at time and a half", "11414")
	if a != b || a == 0 {
		t.Errorf("band pricing not stable: %d vs %d", a, b)
	}
	// A day-based payment is a whole multiple of the daily band.
	days := hrAmountPence("Payment in lieu of 3 days annual leave", "10634")
	for _, band := range hrDailyBands {
		if days == 3*band {
			return
		}
	}
	t.Errorf("day payment %d is not three days of any band", days)
}

// Every visible entry's amount is consistent with its instruction: any
// plain GBP figure in the text equals the amount, and non-monetary
// changes carry none.
func TestHRAmountCoherence(t *testing.T) {
	now := hrTestClock(hrGoldenDay)()
	entries, _ := hrRegister(now, hrCurrentPayday(now))
	for _, e := range entries {
		amount := hrAmount(e.ChangeDetail, e.Employee)
		if m := hrPerUnit.FindStringSubmatch(e.ChangeDetail); m != nil {
			n, _ := strconv.ParseFloat(m[1], 64)
			rate, _ := strconv.ParseFloat(m[2], 64)
			if want := fmt.Sprintf("%.2f", n*rate); amount != want {
				t.Errorf("HR-%s: %d × %s should be %s, got %q (%s)", e.ID, int(n), m[2], want, amount, e.ChangeDetail)
			}
			continue
		}
		if m := hrPlainGBP.FindStringSubmatch(e.ChangeDetail); m != nil {
			want := m[1]
			if strings.Contains(e.ChangeDetail, "overpayment") || strings.Contains(e.ChangeDetail, "recovery") {
				want = "-" + want // clawbacks are deductions
			}
			if amount != "" && amount != want && !(len(want) < len(amount) && amount[:len(want)] == want) {
				t.Errorf("HR-%s: text says GBP %s but amount is %q (%s)", e.ID, m[1], amount, e.ChangeDetail)
			}
		}
		if amount != "" && hrHoursFig.FindStringSubmatch(e.ChangeDetail) == nil && hrDaysFig.FindStringSubmatch(e.ChangeDetail) == nil && hrWeeksFig.FindStringSubmatch(e.ChangeDetail) == nil && hrPlainGBP.FindStringSubmatch(e.ChangeDetail) == nil && hrPerUnit.FindStringSubmatch(e.ChangeDetail) == nil {
			t.Errorf("HR-%s: amount %q with no derivable figure: %s", e.ID, amount, e.ChangeDetail)
		}
	}
}
