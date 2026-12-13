package microverse

import (
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The register is a deterministic function of the payroll calendar: a given
// pay period always produces the same cases, received on the same calendar
// days, carrying the same references. Only workflow status advances with the
// real clock, so repeat visits on different days see a history that never
// mutates retroactively but does move forward, and the archive rolls one
// period every payday. Activity runs on business days, changes received
// inside the payroll cut-off are paid the following period, and approvals
// always complete before the pay date they feed.
type hrRun struct {
	Period    string
	Date      string
	Count     int
	Withdrawn int
	Rejected  int
}
type hrEntry struct {
	hrCase
	Logged, Pay time.Time
	// Approver is who signed the payroll approval: the line manager, or
	// their deputy when the manager is away.
	Approver string
	Deputy   bool
	// PendingDays, ApproveDays, WithdrawDays and RejectDays are business-
	// day offsets from Logged; WithdrawDays and RejectDays are zero when
	// the case runs to approval.
	PendingDays, ApproveDays, WithdrawDays, RejectDays int
}

// Received renders the received date for templates.
func (e hrEntry) Received() string { return e.Logged.Format("02 Jan 2006") }

type hrTemplate struct {
	emp, name, team, office, manager, centre, change string
	// detail may hold one %d verb; nlo..nhi is the range it is drawn from.
	detail   string
	nlo, nhi int
	// recurring payments legitimately repeat each period they are picked;
	// one-off instructions appear at most once per retained window.
	recurring bool
	// season lists the calendar months (1..12) the change is received in.
	season string
	// back is how many months before the pay period the instruction's {M}
	// placeholder names; arrears and backpay always reference a past run.
	back int
}

// Fictional staff of a small UK company. Every identity, payroll ID, cost
// centre, manager, amount and instruction is invented.
var hrRoster = []hrTemplate{
	// Recurring payments: standard schemes that legitimately repeat.
	{"10104", "Aidan Walker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "On call", "Weekend duty rota, %d rotations at GBP 150 per rotation", 2, 6, true, "", 0},
	{"07632", "Leo Parker", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "On call", "Weekend duty rota, %d rotations at GBP 150 per rotation", 2, 6, true, "", 0},
	{"09771", "Robin Ellis", "Engineering", "Bristol", "Bianca Osei", "ENG-410", "On call", "Duty rota cover, %d weekday shifts at GBP 96 per shift", 2, 5, true, "", 0},
	{"10713", "Tara Hughes", "Facilities", "Leeds", "Sofia Evans", "FAC-167", "On call", "Out-of-hours callout rota, %d callouts at GBP 45 per callout", 2, 6, true, "", 0},
	{"11414", "Zoe Marsh", "Operations", "Leeds", "James Harding", "OPS-210", "Overtime", "Stocktake cover, %d hours at time and a half", 3, 8, true, "", 0},
	{"11742", "Rowan Kemp", "Facilities", "Leeds", "Aisha Benning", "FAC-167", "Overtime", "Building access cover, %d hours at standard rate", 4, 9, true, "", 0},
	{"10498", "Rhys Morgan", "Facilities", "Leeds", "Sofia Evans", "FAC-167", "Overtime", "Snow gritting callout, %d hours at time and a half", 2, 6, true, "11,12,1,2", 0},
	{"06511", "Leila Atkins", "Facilities", "Leeds", "Brendan Nkemelu", "FAC-167", "Overtime", "Deep clean weekend, %d hours at time and a half", 5, 9, true, "", 0},
	{"07923", "Grace Miller", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Shift premium", "Twilight shift supplement, %d shifts at GBP 12 per shift", 8, 16, true, "", 0},
	{"07758", "Tom Fletcher", "Operations", "Leeds", "James Harding", "OPS-210", "Shift premium", "Night shift supplement for %d shifts at GBP 22 per shift", 6, 14, true, "", 0},
	{"09276", "Sara Khan", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Overtime", "Peak period cover, %d hours at time and a quarter", 6, 12, true, "", 0},
	{"08210", "Neal Morris", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Quarterly commission reconciliation, additional GBP %d", 120, 480, true, "", 0},
	{"08851", "Chloe Bennett", "Sales", "Leeds", "Devi Anand", "SAL-202", "Commission adjustment", "Split territory commission, GBP %d", 180, 520, true, "", 0},
	{"10835", "Eleanor Price", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Overtime", "Late shift cover, %d hours at time and a quarter", 4, 8, true, "", 0},

	// One-off instructions: each appears at most once per retained window.
	{"10634", "Maya Collins", "Operations", "Leeds", "James Harding", "OPS-210", "Contract extension", "Extend fixed term by six months, 37.5 hours per week", 0, 0, false, "", 0},
	{"08419", "Oliver Shah", "Finance", "London", "Priya Patel", "FIN-118", "Cost centre transfer", "Move from FIN-140 to FIN-118 on team restructure", 0, 0, false, "", 0},
	{"09603", "Nina Bell", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Parental leave", "Shared parental leave, 6 weeks at statutory rate", 0, 0, false, "", 0},
	{"07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Mileage correction", "Client mileage underpayment, GBP 42.75", 0, 0, false, "", 0},
	{"09276", "Sara Khan", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Return to work", "Resume 30 hours per week following phased return", 0, 0, false, "", 0},
	{"11307", "Peter Lang", "Finance", "Bristol", "Priya Patel", "FIN-140", "Hours amendment", "Increase weekly hours from 30 to 35", 0, 0, false, "", 0},
	{"10225", "Anna Holt", "Sales", "London", "Devi Anand", "SAL-202", "Contract extension", "Extend maternity cover by three months", 0, 0, false, "", 0},
	{"08662", "James Cooper", "Finance", "London", "Claire Fontaine", "FIN-140", "Professional subscription", "Reimburse ACCA membership, GBP 164", 0, 0, false, "", 0},
	{"10387", "Alice Okafor", "Sales", "London", "Louise Webb", "SAL-202", "Allowance adjustment", "Remove temporary travel allowance", 0, 0, false, "", 0},
	{"08112", "William Grant", "Finance", "London", "Priya Patel", "FIN-118", "Hours amendment", "Move to 0.8 FTE following flexible working review", 0, 0, false, "", 0},
	{"10987", "Hannah Brooks", "Customer Support", "Bristol", "Nadia Whitfield", "CS-026", "Leave carryover", "Payment in lieu of 5 days untaken leave", 0, 0, false, "", 0},
	{"06940", "Fiona West", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Return to work", "Restore full-time hours after extended leave", 0, 0, false, "", 0},
	{"11076", "Ivan Petrov", "Finance", "London", "Claire Fontaine", "FIN-118", "Cost centre transfer", "Allocate 50% of time to FIN-140 project code", 0, 0, false, "", 0},
	{"11549", "Daniel Osei", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Contract extension", "Extend apprenticeship contract by 12 months", 0, 0, false, "", 0},
	{"09558", "Priya Nair", "Customer Support", "London", "Nadia Whitfield", "CS-026", "Return to work", "Phased return, 20 hours per week for two weeks", 0, 0, false, "", 0},
	{"12107", "Sofia Lindqvist", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Training reimbursement", "Reimburse Kubernetes certification, GBP 275", 0, 0, false, "", 0},
	{"12213", "Ravi Desai", "Finance", "London", "Priya Patel", "FIN-140", "Pension correction", "Restore 5% employer contribution from 01 {M}", 0, 0, false, "", 3},
	{"12298", "Emma Clarkson", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Hours amendment", "Reduce to 24 hours across three days", 0, 0, false, "", 0},
	{"12344", "Joshua Wright", "Operations", "Leeds", "James Harding", "OPS-210", "Grading change", "Move to team leader grade 4 from April", 0, 0, false, "", 0},
	{"12402", "Nia Pritchard", "Sales", "London", "Devi Anand", "SAL-202", "Bonus adjustment", "Correct Q2 bonus proration, GBP 118.40", 0, 0, false, "7,8,9,10,11,12", 0},
	{"12477", "Karim Aziz", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Relocation support", "Relocation allowance instalment, GBP 350", 0, 0, false, "", 0},
	{"12519", "Lucy Hammond", "Finance", "Bristol", "Claire Fontaine", "FIN-140", "Mileage correction", "Site visit mileage, GBP 63.20 underclaimed", 0, 0, false, "", 0},
	{"12584", "Ben Carter", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Contract extension", "Extend seasonal contract by eight weeks", 0, 0, false, "", 0},
	{"12630", "Aisha Rahman", "Customer Support", "Bristol", "Nadia Whitfield", "CS-026", "Leave carryover", "Payment in lieu of 4 days annual leave", 0, 0, false, "", 0},
	{"12699", "Callum Fraser", "Facilities", "Leeds", "Sofia Evans", "FAC-167", "Training reimbursement", "Reimburse forklift refresher course, GBP 180", 0, 0, false, "", 0},
	{"12751", "Nadia Rossi", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Reconcile disputed renewal split, GBP 224.60", 0, 0, false, "", 0},
	{"12806", "Theo Walsh", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Hours amendment", "Move to 9-day fortnight, 40 hours", 0, 0, false, "", 0},
	{"12877", "Freya Dawson", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Allowance adjustment", "Add home working allowance, GBP 26 per month", 0, 0, false, "", 0},
	{"12930", "Mohammed Aslam", "Finance", "London", "Claire Fontaine", "FIN-118", "Professional subscription", "Reimburse CIMA membership, GBP 142", 0, 0, false, "", 0},
	{"12988", "Isla MacLeod", "Operations", "Leeds", "James Harding", "OPS-210", "Shift premium", "Acting shift supervisor premium, 12 shifts at GBP 18 per shift", 0, 0, false, "", 0},
	{"13042", "Dmitri Volkov", "Sales", "London", "Devi Anand", "SAL-202", "Allowance adjustment", "Increase car allowance to GBP 325 per month", 0, 0, false, "", 0},
	{"13097", "Charlotte Vane", "Finance", "London", "Priya Patel", "FIN-118", "Contract extension", "Extend audit support cover by two months", 0, 0, false, "", 0},
	{"13153", "Samuel Osei-Twum", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Overtime", "Commissioning weekend, 9 hours at time and a half", 0, 0, false, "", 0},
	{"13208", "Gemma Pike", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Grading change", "Progression to grade 3 after appraisal", 0, 0, false, "", 0},
	{"13261", "Harold Jensen", "Facilities", "Leeds", "Brendan Nkemelu", "FAC-167", "Pension correction", "Correct missed auto-enrolment from 01 {M}", 0, 0, false, "", 3},
	{"13315", "Priyanka Kapoor", "Customer Support", "Bristol", "Nadia Whitfield", "CS-026", "Hours amendment", "Increase to 37.5 hours on permanent contract", 0, 0, false, "", 0},
	{"13370", "Owen Bryson", "Sales", "London", "Louise Webb", "SAL-202", "Mileage correction", "Quarterly mileage reconciliation, GBP 87.10", 0, 0, false, "", 0},
	{"13424", "Talia Green", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Parental leave", "Additional statutory paternity pay, 2 weeks at the statutory rate", 0, 0, false, "", 0},
	{"13479", "Malachy Byrne", "Operations", "Leeds", "James Harding", "OPS-210", "Leave carryover", "Excess overtime leave buyout, 3 days", 0, 0, false, "", 0},
	{"13533", "Yasmin Farah", "Finance", "London", "Claire Fontaine", "FIN-140", "Travel reimbursement", "Reimburse visa renewal travel, GBP 96", 0, 0, false, "", 0},
	{"13588", "Colin Marsh", "Facilities", "Leeds", "Sofia Evans", "FAC-167", "Overtime", "Year-end stocktake weekend, 10 hours at time and a half", 0, 0, false, "3,4", 0},
	{"13642", "Bianca Silva", "Sales", "London", "Devi Anand", "SAL-202", "Contract extension", "Extend probation by two months", 0, 0, false, "", 0},
	{"13697", "Rory Quinn", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Training reimbursement", "Reimburse working-at-height course, GBP 210", 0, 0, false, "", 0},
	{"13751", "Amara Nwosu", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Contract extension", "Extend temporary cover by six weeks", 0, 0, false, "", 0},
	{"13805", "Viktor Malek", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Shift premium", "Cover supervisor premium, 8 shifts at GBP 15 per shift", 0, 0, false, "", 0},
	{"13860", "Elodie Laurent", "Finance", "Bristol", "Priya Patel", "FIN-140", "Professional subscription", "Reimburse AAT membership, GBP 92", 0, 0, false, "", 0},
	{"13914", "Jonas Weber", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Relocation support", "Relocation allowance final instalment, GBP 400", 0, 0, false, "", 0},
	{"13969", "Sarah Boyle", "Sales", "London", "Louise Webb", "SAL-202", "Bonus adjustment", "Spot bonus for Q3 campaign, GBP 250", 0, 0, false, "10,11,12,1,2", 0},
	{"14021", "Tomasz Kowalski", "Operations", "Bristol", "James Harding", "OPS-210", "Hours amendment", "Temporary 45-hour weeks for peak dispatch", 0, 0, false, "", 0},
	{"14076", "Delphine Osei", "Customer Support", "Bristol", "Nadia Whitfield", "CS-026", "Grading change", "Move to senior agent grade 3", 0, 0, false, "", 0},
	{"14130", "Hugo Bramley", "Facilities", "Leeds", "Brendan Nkemelu", "FAC-167", "Overtime", "Summer shutdown reconfiguration, 12 hours at time and a half", 0, 0, false, "6,7", 0},
	{"14185", "Marta Nowak", "Finance", "London", "Priya Patel", "FIN-118", "Hours amendment", "Compressed hours, 37.5 over four days", 0, 0, false, "", 0},
	{"14239", "Kofi Mensah", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "On call", "Out-of-hours incident standby, 2 weekends at GBP 160 per weekend", 0, 0, false, "", 0},
	{"14294", "Ingrid Solberg", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Travel reimbursement", "Reimburse safety boot allowance, GBP 75", 0, 0, false, "", 0},
	{"14348", "Dara O'Neill", "Sales", "London", "Devi Anand", "SAL-202", "Allowance adjustment", "Remove car allowance on company vehicle transfer", 0, 0, false, "", 0},
	{"14402", "Ffion Hughes", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Leave carryover", "Payment in lieu of 2 days carried over", 0, 0, false, "", 0},
	{"10634", "Maya Collins", "Operations", "Leeds", "James Harding", "OPS-210", "Leave carryover", "Payment in lieu of 3 days untaken leave", 0, 0, false, "", 0},
	{"08419", "Oliver Shah", "Finance", "London", "Priya Patel", "FIN-118", "Training reimbursement", "Reimburse regulatory exam fee, GBP 310", 0, 0, false, "", 0},
	{"09603", "Nina Bell", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Training reimbursement", "Reimburse design systems workshop, GBP 240", 0, 0, false, "", 0},
	{"07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Bonus adjustment", "Client bonus accelerator underpaid, GBP 96.20", 0, 0, false, "", 0},
	{"11307", "Peter Lang", "Finance", "Bristol", "Priya Patel", "FIN-140", "Mileage correction", "Inter-site mileage underpayment, GBP 28.60", 0, 0, false, "", 0},
	{"10225", "Anna Holt", "Sales", "London", "Devi Anand", "SAL-202", "Allowance adjustment", "Add phone allowance, GBP 12 per month", 0, 0, false, "", 0},
	{"08662", "James Cooper", "Finance", "London", "Claire Fontaine", "FIN-140", "Pension correction", "Apply salary sacrifice from 01 {M}", 0, 0, false, "", 3},
	{"10387", "Alice Okafor", "Sales", "London", "Louise Webb", "SAL-202", "Contract extension", "Extend temporary contract to end of Q3", 0, 0, false, "", 0},
	{"08112", "William Grant", "Finance", "London", "Priya Patel", "FIN-118", "Professional subscription", "Reimburse ICAEW membership, GBP 189", 0, 0, false, "", 0},
	{"10987", "Hannah Brooks", "Customer Support", "Bristol", "Nadia Whitfield", "CS-026", "Hours amendment", "Increase to 30 hours across four days", 0, 0, false, "", 0},
	{"06940", "Fiona West", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Allowance adjustment", "Remove weekend work supplement", 0, 0, false, "", 0},
	{"11076", "Ivan Petrov", "Finance", "London", "Claire Fontaine", "FIN-118", "Travel reimbursement", "Reimburse audit travel, GBP 145.40", 0, 0, false, "", 0},
	{"11549", "Daniel Osei", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Training reimbursement", "Reimburse NVQ assessment, GBP 225", 0, 0, false, "", 0},
	{"09558", "Priya Nair", "Customer Support", "London", "Nadia Whitfield", "CS-026", "Leave carryover", "Payment in lieu of 2 days untaken leave", 0, 0, false, "", 0},
	{"12107", "Sofia Lindqvist", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "On call", "Release weekend standby, 1 rotation at GBP 150", 0, 0, false, "", 0},
	{"12213", "Ravi Desai", "Finance", "London", "Priya Patel", "FIN-140", "Mileage correction", "Quarterly mileage reconciliation, GBP 54.30", 0, 0, false, "", 0},
	{"12298", "Emma Clarkson", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Contract extension", "Extend fixed term by four months", 0, 0, false, "", 0},
	{"12344", "Joshua Wright", "Operations", "Leeds", "James Harding", "OPS-210", "Overtime", "Black Friday dispatch cover, 11 hours at time and a half", 0, 0, false, "11,12", 0},
	{"12584", "Ben Carter", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Grading change", "Acting team leader grade for 12 weeks", 0, 0, false, "", 0},
	{"12751", "Nadia Rossi", "Sales", "London", "Louise Webb", "SAL-202", "Bonus adjustment", "Prorate onboarding bonus, GBP 175", 0, 0, false, "", 0},
	{"12806", "Theo Walsh", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Relocation support", "Relocation travel claim, GBP 220", 0, 0, false, "", 0},
	{"13097", "Charlotte Vane", "Finance", "London", "Priya Patel", "FIN-118", "Mileage correction", "Client site mileage, GBP 71.80", 0, 0, false, "", 0},
	{"13424", "Talia Green", "Engineering", "Bristol", "Raphael Adeyemi", "ENG-418", "Leave carryover", "Payment in lieu of 5 days carried-over leave", 0, 0, false, "", 0},
	{"13969", "Sarah Boyle", "Sales", "London", "Louise Webb", "SAL-202", "Mileage correction", "Territory mileage overpayment, GBP 19.05", 0, 0, false, "", 0},
	{"14185", "Marta Nowak", "Finance", "London", "Priya Patel", "FIN-118", "Training reimbursement", "Reimburse AML refresher course, GBP 130", 0, 0, false, "", 0},
	{"14348", "Dara O'Neill", "Sales", "London", "Devi Anand", "SAL-202", "Contract extension", "Extend probation by one month", 0, 0, false, "", 0},
	{"14402", "Ffion Hughes", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Allowance adjustment", "Add language skills allowance, GBP 35 per month", 0, 0, false, "", 0},
	{"07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Arrears payment", "{M} payroll underpayment, GBP 51.20", 0, 0, false, "", 2},
	{"13208", "Gemma Pike", "Operations", "Leeds", "Priya Sutton", "OPS-210", "Backpay", "Grading change backpay to 01 {M}, GBP 214", 0, 0, false, "", 2},
	{"06511", "Leila Atkins", "Facilities", "Leeds", "Brendan Nkemelu", "FAC-167", "Arrears payment", "Missed overtime from the {M} run, GBP 76.10", 0, 0, false, "", 2},
	{"12877", "Freya Dawson", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Backpay", "Contract uplift backpay from 01 {M}, GBP 168.45", 0, 0, false, "", 1},
	{"09771", "Robin Ellis", "Engineering", "Bristol", "Bianca Osei", "ENG-410", "Arrears payment", "On-call callout omitted from the {M} run, GBP 45", 0, 0, false, "", 2},
}

const (
	hrRefBase       = 8900
	hrClosedPeriods = 6
	// Changes received closer to the pay date than this many business days
	// are paid the following period, like a real payroll cut-off.
	hrCutOffDays = 3
)

var hrEpoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func hrIsBusinessDay(t time.Time) bool {
	switch t.Weekday() {
	case time.Saturday, time.Sunday:
		return false
	}
	return !hrIsBankHoliday(t)
}

// hrEaster is the anonymous Gregorian computus, cached per year.
var hrEasterCache = map[int]time.Time{}

func hrEaster(year int) time.Time {
	if e, ok := hrEasterCache[year]; ok {
		return e
	}
	a := year % 19
	b := year / 100
	c := year % 100
	d := b / 4
	e := b % 4
	f := (b + 8) / 25
	g := (b - f + 1) / 3
	h := (19*a + b - d - g + 15) % 30
	i := c / 4
	k := c % 4
	l := (32 + 2*e + 2*i - h - k) % 7
	m := (a + 11*h + 22*l) / 451
	easter := time.Date(year, time.Month((h+l-7*m+114)/31), ((h+l-7*m+114)%31)+1, 0, 0, 0, 0, time.UTC)
	hrEasterCache[year] = easter
	return easter
}

// hrIsBankHoliday reports England and Wales bank holidays.
func hrIsBankHoliday(t time.Time) bool {
	m, day := t.Month(), t.Day()
	if (m == time.January && day == 1) || (m == time.December && (day == 25 || day == 26)) {
		return true
	}
	year, yday := t.Year(), t.YearDay()
	easter := hrEaster(year)
	switch yday {
	case easter.YearDay() - 2: // Good Friday
		return true
	case easter.YearDay() + 1: // Easter Monday
		return true
	}
	switch m {
	case time.May:
		if t.Weekday() == time.Monday && (day <= 7 || day >= 25) {
			return true // early May and spring bank holidays
		}
	case time.August:
		if t.Weekday() == time.Monday && day >= 25 {
			return true // summer bank holiday
		}
	}
	return false
}

// hrAddBusinessDays advances n business days; weekends are skipped.
func hrAddBusinessDays(t time.Time, n int) time.Time {
	t = t.UTC()
	for n > 0 {
		t = t.AddDate(0, 0, 1)
		if hrIsBusinessDay(t) {
			n--
		}
	}
	return t
}

// hrBusinessDays counts business days in (from, to].
func hrBusinessDays(from, to time.Time) int {
	if !to.After(from) {
		return 0
	}
	days := 0
	for t := from.AddDate(0, 0, 1); !t.After(to); t = t.AddDate(0, 0, 1) {
		if hrIsBusinessDay(t) {
			days++
		}
	}
	return days
}

// hrLastBusinessDay is the most recent day the office was open.
func hrLastBusinessDay(t time.Time) time.Time {
	t = t.UTC()
	for !hrIsBusinessDay(t) {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

// hrCurrentPayday is the pay period a request logged now belongs to: the
// first payday whose whole working day is still ahead.
func hrCurrentPayday(now time.Time) time.Time {
	p := hrPayday(now.Year(), now.Month())
	if !now.Before(p.AddDate(0, 0, 1)) {
		p = hrPayday(now.Year(), now.Month()+1)
	}
	return p
}

// hrPaydayFor is the payday that pays a request received on the given day:
// the first payday at least the cut-off ahead of it.
func hrPaydayFor(received time.Time) time.Time {
	p := hrPayday(received.Year(), received.Month())
	if hrBusinessDays(received, p) < hrCutOffDays {
		p = hrPayday(received.Year(), received.Month()+1)
	}
	return p
}

type hrRand struct{ s uint64 }

func newHRRand(seed string) *hrRand {
	h := fnv.New64a()
	h.Write([]byte(seed))
	return &hrRand{s: h.Sum64() | 1}
}
func (r *hrRand) next() uint64 {
	x := r.s
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	r.s = x
	return x
}
func (r *hrRand) perm(n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := int(r.next() % uint64(i+1))
		p[i], p[j] = p[j], p[i]
	}
	return p
}

type hrPick struct {
	tmpl     int
	n        int
	received time.Time
	deputy   bool
	// refLag is how many business days after receipt the request was
	// registered, so reference order occasionally inverts like real
	// multi-administrator intake.
	refLag int
	// pending, approve, withdraw and reject are business-day offsets from
	// received; withdraw and reject are zero when unused.
	pending, approve, withdraw, reject int
}

func hrInSeason(t hrTemplate, months map[time.Month]bool) bool {
	if t.season == "" {
		return true
	}
	for _, part := range strings.Split(t.season, ",") {
		if m, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && months[time.Month(m)] {
			return true
		}
	}
	return false
}

// Monthly intake has a shape: new-year starters and the April pay review
// bring extra changes, the December holiday period fewer.
func hrMonthVolume(m time.Month) int {
	switch m {
	case time.January, time.April:
		return 2
	case time.December:
		return -1
	}
	return 0
}

// A period's cases depend only on the period itself, never on when it is
// viewed, so a period keeps its cases after it closes. Changes already used
// in the two previous periods rest, and one-off instructions never repeat
// inside the retained window.
func hrPeriodPicks(payday time.Time, exclude map[int]bool) []hrPick {
	r := newHRRand("hr-period:" + payday.Format("2006-01-02"))
	prev := hrPayday(payday.Year(), payday.Month()-1)
	window := hrBusinessDays(prev, payday) - hrCutOffDays
	if window < 8 {
		window = 8
	}
	months := map[time.Month]bool{prev.Month(): true, payday.Month(): true}
	// Withdrawal frequency itself varies from period to period, like real
	// attrition: some months several requests are pulled, some none.
	withdrawRate := 6 + int(r.next()%7)
	n := 6 + int(r.next()%9) + hrMonthVolume(payday.Month())
	order := r.perm(len(hrRoster))
	picks := make([]hrPick, 0, n)
	used := make(map[string]bool)
	days := make(map[int]int)
	refDates := map[time.Time]int{}
	withdrawnSoFar, rejectedSoFar := 0, 0
	for _, i := range order {
		if len(picks) == n {
			break
		}
		t := hrRoster[i]
		if exclude[i] || used[t.name] || !hrInSeason(t, months) {
			continue
		}
		var slot int
		if len(picks) == 0 {
			slot = 1 + int(r.next()%5) // the usual late submission from the previous month
		} else {
			slot = 1 + int(r.next()%uint64(window))
		}
		received := hrAddBusinessDays(prev, slot)
		// A day only carries as many new references as the counter issued,
		// counting both same-day receipts and any request registered late.
		dayIdx := int(received.Sub(hrEpoch).Hours() / 24)
		capacity := 2
		if dayIdx >= 0 {
			capacity = hrRefDay(dayIdx)
		}
		if refDates[received] >= capacity {
			continue
		}
		if t.season != "" && !hrInSeason(t, map[time.Month]bool{received.Month(): true}) {
			continue // seasonal work is only received in its season
		}
		days[slot]++
		refDates[received]++
		used[t.name] = true
		pick := hrPick{tmpl: i, received: received, pending: 1 + int(r.next()%3)}
		pick.approve = pick.pending + 1 + int(r.next()%10) // most clear within a week, some chase on
		if r.next()%9 == 0 {
			pick.approve = pick.pending // the occasional same-day sign-off
		}
		if gap := hrBusinessDays(pick.received, payday); pick.approve > gap-1 {
			pick.approve = gap - 1 // approvals complete before the pay run, not on it
		}
		if pick.approve <= pick.pending {
			pick.pending = pick.approve - 1
			if pick.pending < 1 {
				pick.pending = 1
				pick.approve = 2
			}
		}
		// A few requests are withdrawn by the employee before authorisation
		// completes; real registers are not one long success story, but
		// attrition never dominates a whole period either.
		if withdrawnSoFar < 2 && pick.approve > pick.pending+1 && r.next()%uint64(withdrawRate) == 0 {
			withdrawnSoFar++
			pick.withdraw = pick.pending + 1
			if pick.approve > pick.pending+2 && r.next()%2 == 0 {
				pick.withdraw = pick.pending + 2
			}
		} else if rejectedSoFar < 1 && pick.approve > pick.pending+1 && r.next()%12 == 0 {
			// The occasional request is refused at authorisation; not every
			// pipeline ends in a payment.
			rejectedSoFar++
			pick.reject = pick.pending + 1
			if pick.approve > pick.pending+2 && r.next()%3 == 0 {
				pick.reject = pick.pending + 2
			}
		}
		pick.deputy = r.next()%6 == 0
		if t.nhi > t.nlo {
			pick.n = t.nlo + int(r.next()%uint64(t.nhi-t.nlo+1))
		}
		// Sole requests are occasionally registered a few days after
		// receipt, so reference order inverts against received order the
		// way multi-administrator intake does.
		if days[slot] == 1 && r.next()%9 == 0 {
			refDay := hrAddBusinessDays(pick.received, 2+int(r.next()%2))
			if idx := int(refDay.Sub(hrEpoch).Hours() / 24); (idx < 0 || hrRefDay(idx) >= 1) && refDates[refDay] == 0 {
				refDates[refDay] = 1
				pick.refLag = int(hrBusinessDays(pick.received, refDay))
			}
		}
		picks = append(picks, pick)
	}
	sort.Slice(picks, func(a, b int) bool {
		if picks[a].received.Equal(picks[b].received) {
			return picks[a].tmpl < picks[b].tmpl
		}
		return picks[a].received.Before(picks[b].received)
	})
	return picks
}

// hrRefDay is how many reference numbers day d burns. Intake is
// event-driven: whole weeks run hot or quiet, weekends are near-silent,
// and occasional days burst.
func hrRefDay(d int) int {
	day := hrEpoch.AddDate(0, 0, d)
	h := fnv.New32a()
	h.Write([]byte{byte(d), byte(d >> 8), byte(d >> 16)})
	v := h.Sum32()
	if !hrIsBusinessDay(day) {
		return int(v % 2) // weekends are nearly silent
	}
	w := fnv.New32a()
	w.Write([]byte{'w', byte(d / 7), byte(d / 21), byte(d >> 11)})
	n := 1 + int(w.Sum32()%3) + int(v%2)
	if v%37 == 0 {
		n += 4 // intake burst
	}
	return n
}

var (
	hrRefMu  sync.Mutex
	hrRefCum = []int{0} // hrRefCum[d] = numbers burned before day d
)

// References are a pure function of the received date, so they are stable
// per case, increase with time and leave believable gaps for other request
// types. Intake is event-driven rather than arithmetic: whole weeks run hot
// or quiet, weekends are near-silent, and occasional days burst. Only days
// that can host register cases need to reserve tie space.
func hrRefFor(received time.Time, tie int) string {
	days := int(received.Sub(hrEpoch).Hours() / 24)
	if days < 0 {
		return strconv.Itoa(hrRefBase + days*2 + tie) // before the epoch the counter ran plainly
	}
	hrRefMu.Lock()
	for d := len(hrRefCum); d <= days; d++ {
		hrRefCum = append(hrRefCum, hrRefCum[d-1]+hrRefDay(d-1))
	}
	hrRefMu.Unlock()
	return strconv.Itoa(hrRefBase + hrRefCum[days] + tie)
}

// hrAmountPence derives the payment in pence implied by a resolved
// instruction. Explicit figures are taken literally; hours and days are
// priced from the employee's pay band, which is stable per payroll ID.
// Zero means no money moves.
var (
	hrPerUnit  = regexp.MustCompile(`(\d+(?:\.\d+)?) (?:[a-z]+ )*[a-z]+ at GBP (\d+(?:\.\d+)?) per [a-z]+`)
	hrPlainGBP = regexp.MustCompile(`GBP (\d+(?:\.\d{2})?)`)
	hrHoursFig = regexp.MustCompile(`(\d+(?:\.\d+)?) hours`)
	hrDaysFig  = regexp.MustCompile(`(\d+) days`)
	hrWeeksFig = regexp.MustCompile(`(\d+) weeks`)
)

// Standard hourly and daily rates by pay band.
var (
	hrHourlyBands = []int64{1250, 1380, 1500, 1675, 1850}
	hrDailyBands  = []int64{9600, 11250, 12900, 14500}
)

func hrBand(payrollID string, bands []int64) int64 {
	h := fnv.New32a()
	h.Write([]byte(payrollID))
	return bands[h.Sum32()%uint32(len(bands))]
}

func hrAmountPence(detail, payrollID string) int64 {
	if m := hrPerUnit.FindStringSubmatch(detail); m != nil {
		n, _ := strconv.Atoi(m[1])
		rate, _ := strconv.ParseFloat(m[2], 64)
		return int64(math.Round(float64(n) * rate * 100))
	}
	// Hours only carry a payment when the instruction states a rate
	// qualifier; plain hours amendments move no money.
	if m := hrHoursFig.FindStringSubmatch(detail); m != nil {
		mult := 0.0
		switch {
		case strings.Contains(detail, "time and a half"), strings.Contains(detail, "premium rate"):
			mult = 1.5
		case strings.Contains(detail, "time and a quarter"):
			mult = 1.25
		case strings.Contains(detail, "standard rate"):
			mult = 1.0
		}
		if mult > 0 {
			hours, _ := strconv.ParseFloat(m[1], 64)
			return int64(math.Round(hours * mult * float64(hrBand(payrollID, hrHourlyBands))))
		}
	}
	if m := hrDaysFig.FindStringSubmatch(detail); m != nil && (strings.Contains(detail, "in lieu") || strings.Contains(detail, "buyout")) {
		days, _ := strconv.Atoi(m[1])
		return int64(days) * hrBand(payrollID, hrDailyBands)
	}
	// Statutory weekly payments are flat-rated for the tax year.
	if m := hrWeeksFig.FindStringSubmatch(detail); m != nil && strings.Contains(detail, "statutory rate") {
		weeks, _ := strconv.Atoi(m[1])
		return int64(weeks) * 18718
	}
	if m := hrPlainGBP.FindStringSubmatch(detail); m != nil {
		v, _ := strconv.ParseFloat(m[1], 64)
		p := int64(math.Round(v * 100))
		if strings.Contains(detail, "overpayment") || strings.Contains(detail, "recovery") {
			p = -p // corrections that claw money back are deductions
		}
		return p
	}
	return 0
}

// hrAmount renders an amount for display, or "" when no money moves.
func hrAmount(detail, payrollID string) string {
	p := hrAmountPence(detail, payrollID)
	if p == 0 {
		return ""
	}
	sign := ""
	if p < 0 {
		sign, p = "-", -p
	}
	return sign + fmt.Sprintf("%d.%02d", p/100, p%100)
}

// hrEventTime renders a stable time-of-day for a history event, the way a
// real audit trail stamps every action during office hours. Two rounds of
// avalanche mixing keep unrelated cases — and stages of the same case —
// from sharing time-of-day echoes. Pay runs are the exception: they are a
// scheduled batch, so every payment is stamped at the same time of day.
func hrEventTime(id string, stage int) string {
	if stage == 3 {
		return "09:00" // the morning payroll batch
	}
	h := fnv.New32a()
	h.Write([]byte(id))
	x := h.Sum32() ^ (uint32(stage)+1)*0x9e3779b9
	x ^= x >> 16
	x *= 0x21f0aaad
	x ^= x >> 15
	x *= 0x735a2d97
	x ^= x >> 15
	minutes := 8*60 + 30 + int(x%540) // 08:30 .. 17:30
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

// Deputy managers step in when the line manager is away, the way a real
// approvals pipeline never depends on exactly one person.
var hrDeputies = map[string]string{
	"Operations":       "Kevin Simmons",
	"Finance":          "Helen Zhou",
	"Engineering":      "Martin Ashworth",
	"Sales":            "Tom Bevan",
	"Customer Support": "Lucie Moreau",
	"Facilities":       "Gordon Preece",
}

// A person's line manager never changes between their own requests.
var hrEmployeeManager = func() map[string]string {
	m := make(map[string]string, len(hrRoster))
	for _, t := range hrRoster {
		if _, ok := m[t.name]; !ok {
			m[t.name] = t.manager
		}
	}
	return m
}()

// hrDirectory lists the staff the register is drawn from, with the fixed
// attributes every one of their register rows agrees with.
type hrPerson struct {
	Name, Team, Office, Manager, PayrollID, CostCentre string
}

var hrDirectory = func() []hrPerson {
	seen := map[string]bool{}
	var people []hrPerson
	for _, t := range hrRoster {
		if seen[t.name] {
			continue
		}
		seen[t.name] = true
		manager := t.manager
		if m, ok := hrEmployeeManager[t.name]; ok {
			manager = m
		}
		people = append(people, hrPerson{t.name, t.team, t.office, manager, t.emp, t.centre})
	}
	sort.Slice(people, func(i, j int) bool { return people[i].Name < people[j].Name })
	return people
}()

func hrRegister(now, payday time.Time) ([]hrEntry, []hrRun) {
	// The payroll sequence is generated from the epoch, not from the visible
	// window, so a period's cases never change when older periods slide out
	// of retention. Only the last closed periods and the current one are
	// materialised. One-off instructions rest for nine periods — longer than
	// the retained window — so no view ever sees the same instruction twice.
	var periods []time.Time
	for p := hrPayday(hrEpoch.Year(), hrEpoch.Month()); !p.After(payday); p = hrPayday(p.Year(), p.Month()+1) {
		periods = append(periods, p)
	}
	firstVisible := len(periods) - (hrClosedPeriods + 1)
	if firstVisible < 0 {
		firstVisible = 0
	}

	var entries []hrEntry
	counts := make(map[string]int)
	withdrawn := make(map[string]int)
	rejected := make(map[string]int)
	older, newer := map[int]bool{}, map[int]bool{}
	oneOffLast := map[int]int{}
	volumes := map[string]map[int]bool{}
	var volumeLog []struct {
		key string
		n   int
		at  int
	}
	for idx, p := range periods {
		open := idx == len(periods)-1
		visible := idx >= firstVisible
		exclude := make(map[int]bool, len(older)+len(newer)+len(oneOffLast))
		for t := range older {
			exclude[t] = true
		}
		for t := range newer {
			exclude[t] = true
		}
		for t, at := range oneOffLast {
			if idx-at <= 9 {
				exclude[t] = true
			}
		}
		for i := len(volumeLog) - 1; i >= 0; i-- {
			if v := volumeLog[i]; idx-v.at > 6 {
				if m := volumes[v.key]; m != nil {
					delete(m, v.n)
				}
				volumeLog = append(volumeLog[:i], volumeLog[i+1:]...)
			}
		}
		picks := hrPeriodPicks(p, exclude)
		older, newer = newer, make(map[int]bool)
		ties := map[time.Time]int{}
		for i := range picks {
			pick := picks[i]
			refDate := hrAddBusinessDays(pick.received, pick.refLag)
			tie := ties[refDate]
			ties[refDate] = tie + 1
			newer[pick.tmpl] = true
			t := hrRoster[pick.tmpl]
			if !t.recurring {
				oneOffLast[pick.tmpl] = idx
			}
			detail := t.detail
			if t.nhi > t.nlo {
				// A recurring payment may return, but not with a volume any
				// recent period also used — across everyone on the scheme.
				span := t.nhi - t.nlo + 1
				if volumes[detail] == nil {
					volumes[detail] = make(map[int]bool)
				}
				for k := 0; k < span && volumes[detail][pick.n]; k++ {
					pick.n = t.nlo + (pick.n-t.nlo+1)%span
				}
				volumes[detail][pick.n] = true
				volumeLog = append(volumeLog, struct {
					key string
					n   int
					at  int
				}{detail, pick.n, idx})
				detail = fmt.Sprintf(detail, pick.n)
			}
			if t.back > 0 {
				detail = strings.ReplaceAll(detail, "{M}", p.AddDate(0, -t.back, 0).Format("January"))
			}
			if !visible || open && pick.received.After(now) {
				continue // outside retention, or not logged yet
			}
			status := "Paid" // closed periods have already been through payroll
			if pick.withdraw > 0 {
				status = "Withdrawn"
			}
			if pick.reject > 0 {
				status = "Rejected"
			}
			if open {
				age := hrBusinessDays(pick.received, now)
				status = "Approved"
				if age < pick.approve {
					status = "Awaiting manager"
				}
				if age < pick.pending {
					status = "Pending review"
				}
				if pick.withdraw > 0 && age >= pick.withdraw {
					status = "Withdrawn"
				}
				if pick.reject > 0 && age >= pick.reject {
					status = "Rejected"
				}
			}
			approver := t.manager
			if m, ok := hrEmployeeManager[t.name]; ok {
				approver = m // a person's line manager never changes between their own requests
			}
			if pick.deputy {
				approver = hrDeputies[t.team]
			}
			manager := t.manager
			if m, ok := hrEmployeeManager[t.name]; ok {
				manager = m
			}
			entries = append(entries, hrEntry{hrCase{hrRefFor(hrAddBusinessDays(pick.received, pick.refLag), tie), t.name, t.team, t.office, t.change, status, t.emp, manager, detail, t.centre}, pick.received, p, approver, pick.deputy, pick.pending, pick.approve, pick.withdraw, pick.reject})
			if !open {
				switch {
				case pick.withdraw > 0:
					withdrawn[p.Format("2006-01")]++
				case pick.reject > 0:
					rejected[p.Format("2006-01")]++
				default:
					counts[p.Format("2006-01")]++
				}
			}
		}
	}
	sort.Slice(entries, func(a, b int) bool {
		if entries[a].Logged.Equal(entries[b].Logged) {
			return entries[a].ID > entries[b].ID // same day: newest reference first
		}
		return entries[a].Logged.After(entries[b].Logged)
	})
	runs := make([]hrRun, 0, hrClosedPeriods)
	for i := len(periods) - 2; i >= firstVisible; i-- {
		p := periods[i]
		runs = append(runs, hrRun{p.Format("January 2006"), p.Format("2006-01"), counts[p.Format("2006-01")], withdrawn[p.Format("2006-01")], rejected[p.Format("2006-01")]})
	}
	return entries, runs
}
