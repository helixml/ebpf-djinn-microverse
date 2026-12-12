package microverse

import (
	"hash/fnv"
	"sort"
	"strconv"
	"time"
)

// The register is a deterministic function of the payroll calendar: a given
// pay period always produces the same cases, received on the same calendar
// days, carrying the same references. Only workflow status advances with the
// real clock. Repeat visits on different days therefore see a history that
// never mutates retroactively but does move forward, the way a live register
// does, and the archive rolls forward one period every payday.
type hrRun struct {
	Period string
	Date   string
	Count  int
}
type hrEntry struct {
	hrCase
	Logged, Pay time.Time
	PendingDays, ApproveDays int
}

type hrTemplate struct {
	emp, name, team, office, manager, centre, change, detail string
}

// Fictional staff of a small UK company. Every identity, payroll ID, cost
// centre and manager is invented; recurring employees hold several unrelated
// changes across periods, like a real register.
var hrRoster = []hrTemplate{
	{"10634", "Maya Collins", "Operations", "Leeds", "J. Harding", "OPS-210", "Contract extension", "Extend fixed term by six months, 37.5 hours per week"},
	{"10634", "Maya Collins", "Operations", "Leeds", "J. Harding", "OPS-210", "Overtime", "Weekend stocktake cover, 7 hours at standard rate"},
	{"08419", "Oliver Shah", "Finance", "London", "Priya Patel", "FIN-118", "Cost centre transfer", "Move from FIN-140 to FIN-118"},
	{"08419", "Oliver Shah", "Finance", "London", "Priya Patel", "FIN-118", "Professional subscription", "ACCA membership renewal GBP 199"},
	{"09603", "Nina Bell", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "Parental leave", "Shared parental leave, 6 weeks at statutory rate"},
	{"09603", "Nina Bell", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "Leave carryover", "Carry over 3 days annual leave to next year"},
	{"07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Allowance adjustment", "Car allowance GBP 280 to GBP 325 per month"},
	{"07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Mileage correction", "Mileage underpayment correction GBP 42.75"},
	{"09276", "Sara Khan", "Operations", "Leeds", "J. Harding", "OPS-210", "Return to work", "Resume 30 hours per week following phased return"},
	{"09276", "Sara Khan", "Operations", "Leeds", "J. Harding", "OPS-210", "Hours amendment", "Phased return, 18 hours per week for four weeks"},
	{"11307", "Peter Lang", "Finance", "Bristol", "Priya Patel", "FIN-140", "Hours amendment", "Increase weekly hours from 30 to 35"},
	{"11307", "Peter Lang", "Finance", "Bristol", "Priya Patel", "FIN-140", "Hours amendment", "30 hours across four days"},
	{"10225", "Anna Holt", "Sales", "London", "Louise Webb", "SAL-202", "Contract extension", "Extend maternity cover by three months"},
	{"10225", "Anna Holt", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Quarterly team bonus prorated for part months, GBP 214.60"},
	{"07632", "Leo Parker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "Cost centre transfer", "Move from ENG-410 to ENG-418"},
	{"07632", "Leo Parker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "On call", "Weekend duty rota, two rotations at GBP 150"},
	{"11742", "Rowan Kemp", "Facilities", "Leeds", "S. Evans", "FAC-167", "Overtime", "6 hours building access cover, standard rate"},
	{"11742", "Rowan Kemp", "Facilities", "Leeds", "S. Evans", "FAC-167", "Hours amendment", "Increase to 40 hours during peak period"},
	{"10835", "Eleanor Price", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Hours amendment", "Reduce weekly hours to 32 following flexible working request"},
	{"10835", "Eleanor Price", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Overtime", "Late shift cover, 5.5 hours at time and a quarter"},
	{"08662", "James Cooper", "Finance", "London", "Priya Patel", "FIN-140", "Professional subscription", "Reimburse annual membership GBP 164"},
	{"08662", "James Cooper", "Finance", "London", "Priya Patel", "FIN-140", "Mileage correction", "Mileage rate correction, GBP 18.40 underpayment"},
	{"10387", "Alice Okafor", "Sales", "London", "Louise Webb", "SAL-202", "Allowance adjustment", "Remove temporary travel allowance"},
	{"10387", "Alice Okafor", "Sales", "London", "Louise Webb", "SAL-202", "Contract extension", "Extend probation by two months"},
	{"07758", "Tom Fletcher", "Operations", "Leeds", "J. Harding", "OPS-210", "Shift premium", "Apply night shift supplement for 11 shifts"},
	{"07758", "Tom Fletcher", "Operations", "Leeds", "J. Harding", "OPS-210", "Hours amendment", "Move to 24 hours across three shifts"},
	{"10104", "Aidan Walker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "On call", "Two weekend rotations at GBP 135 per rotation"},
	{"10104", "Aidan Walker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "Training reimbursement", "Reimburse welding certification GBP 320"},
	{"10987", "Hannah Brooks", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Contract extension", "Extend secondment by three months"},
	{"10987", "Hannah Brooks", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Leave carryover", "Payment in lieu of 5 days untaken leave"},
	{"06511", "Leila Atkins", "Facilities", "Leeds", "S. Evans", "FAC-167", "Cost centre transfer", "Allocate site cover to FAC-167"},
	{"06511", "Leila Atkins", "Facilities", "Leeds", "S. Evans", "FAC-167", "Overtime", "Deep clean weekend, 8 hours at time and a half"},
	{"08112", "William Grant", "Finance", "London", "Priya Patel", "FIN-118", "Hours amendment", "Move to 0.8 FTE following flexible working review"},
	{"08112", "William Grant", "Finance", "London", "Priya Patel", "FIN-118", "Pension correction", "Restore 5% employer contribution from April"},
	{"11414", "Zoe Marsh", "Operations", "Leeds", "J. Harding", "OPS-210", "Overtime", "Stocktake cover, 4.5 hours at time and a half"},
	{"11414", "Zoe Marsh", "Operations", "Leeds", "J. Harding", "OPS-210", "Shift premium", "Night shift supplement, six shifts at GBP 22 per shift"},
	{"09771", "Robin Ellis", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "On call", "Duty rota cover, three weekday shifts"},
	{"09771", "Robin Ellis", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Overtime", "Release weekend cover, 6 hours at standard rate"},
	{"06940", "Fiona West", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Return to work", "Restore full-time hours after extended leave"},
	{"06940", "Fiona West", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Hours amendment", "Term-time pattern, 39 weeks per year"},
	{"08210", "Neal Morris", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Reconcile renewals, additional GBP 317.50"},
	{"08210", "Neal Morris", "Sales", "London", "Louise Webb", "SAL-202", "Allowance adjustment", "Add car allowance GBP 240 per month"},
	{"10713", "Tara Hughes", "Facilities", "Leeds", "S. Evans", "FAC-167", "Contract extension", "Temporary cover extended by eight weeks"},
	{"10713", "Tara Hughes", "Facilities", "Leeds", "S. Evans", "FAC-167", "On call", "Bank holiday cover rota, GBP 90 per shift"},
	{"09558", "Priya Nair", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Return to work", "Phased return, 20 hours per week for two weeks"},
	{"11549", "Daniel Osei", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "Contract extension", "Extend apprenticeship contract by 12 months"},
	{"07923", "Grace Miller", "Operations", "Leeds", "J. Harding", "OPS-210", "Shift premium", "Twilight shift supplement for 14 shifts"},
	{"11076", "Ivan Petrov", "Finance", "London", "Priya Patel", "FIN-118", "Cost centre transfer", "Move from FIN-118 to FIN-140 following restructure"},
	{"08851", "Chloe Bennett", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Split territory commission GBP 446.20"},
	{"10498", "Rhys Morgan", "Facilities", "Leeds", "S. Evans", "FAC-167", "Overtime", "Snow gritting callout, 4 hours at premium rate"},
}

const (
	hrRefBase      = 3548
	hrClosedPeriods = 6
)

var hrEpoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// hrCurrentPayday is the pay period a request logged now belongs to: the
// first payday whose whole working day is still ahead.
func hrCurrentPayday(now time.Time) time.Time {
	p := hrPayday(now.Year(), now.Month())
	if !now.Before(p.AddDate(0, 0, 1)) {
		p = hrPayday(now.Year(), now.Month()+1)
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
	tmpl                       int
	received                   time.Time
	pending, approve           int
}

// A period's cases depend only on the period itself, never on when it is
// viewed, so a period keeps its cases after it closes. A change already used
// in the two previous periods rests, the way a real register does not repeat
// the same instruction for the same person month after month.
func hrPeriodPicks(payday time.Time, exclude map[int]bool) []hrPick {
	r := newHRRand("hr-period:" + payday.Format("2006-01-02"))
	prev := hrPayday(payday.Year(), payday.Month()-1)
	window := int(payday.Sub(prev).Hours() / 24)
	n := 8 + int(r.next()%5)
	order := r.perm(len(hrRoster))
	picks := make([]hrPick, 0, n)
	used := make(map[string]bool)
	days := make(map[int]int)
	for _, i := range order {
		if len(picks) == n {
			break
		}
		if exclude[i] {
			continue
		}
		t := hrRoster[i]
		if used[t.name] {
			continue
		}
		var slot int
		if len(picks) == 0 {
			slot = 1 + int(r.next()%5) // the usual late submission from the previous month
		} else {
			slot = 1 + int(r.next()%uint64(window))
		}
		if days[slot] >= 4 {
			continue
		}
		days[slot]++
		used[t.name] = true
		picks = append(picks, hrPick{i, prev.AddDate(0, 0, slot), 1 + int(r.next()%3), 0})
		picks[len(picks)-1].approve = picks[len(picks)-1].pending + 1 + int(r.next()%6)
	}
	sort.Slice(picks, func(a, b int) bool {
		if picks[a].received.Equal(picks[b].received) {
			return picks[a].tmpl < picks[b].tmpl
		}
		return picks[a].received.Before(picks[b].received)
	})
	return picks
}

// References are a pure function of the received date, so they are stable per
// case, increase with time and leave believable gaps for other request types.
func hrRefFor(received time.Time, tie int) string {
	return strconv.Itoa(hrRefBase + int(received.Sub(hrEpoch).Hours()/24)*4 + tie)
}

func hrRegister(now, payday time.Time) ([]hrEntry, []hrRun) {
	periods := make([]time.Time, 0, hrClosedPeriods+1)
	m := payday
	for i := 0; i < hrClosedPeriods; i++ {
		prev := hrPayday(m.Year(), m.Month()-1)
		periods = append([]time.Time{prev}, periods...)
		m = prev
	}
	periods = append(periods, payday)

	var entries []hrEntry
	counts := make(map[string]int)
	older, newer := map[int]bool{}, map[int]bool{}
	for idx, p := range periods {
		open := idx == len(periods)-1
		exclude := make(map[int]bool, len(older)+len(newer))
		for t := range older {
			exclude[t] = true
		}
		for t := range newer {
			exclude[t] = true
		}
		picks := hrPeriodPicks(p, exclude)
		older, newer = newer, make(map[int]bool)
		tie := 0
		for i := range picks {
			if i > 0 && picks[i-1].received.Equal(picks[i].received) {
				tie++
			} else {
				tie = 0
			}
			pick := picks[i]
			newer[pick.tmpl] = true
			if open && pick.received.After(now) {
				continue // not logged yet
			}
			received, pay := pick.received, hrPayday(pick.received.Year(), pick.received.Month())
			if received.After(pay) {
				pay = hrPayday(received.Year(), received.Month()+1)
			}
			status := "Approved"
			if open {
				age := int(now.Sub(received).Hours() / 24)
				if age < pick.approve {
					status = "Awaiting manager"
				}
				if age < pick.pending {
					status = "Pending review"
				}
			}
			t := hrRoster[pick.tmpl]
			entries = append(entries, hrEntry{hrCase{hrRefFor(received, tie), t.name, t.team, t.office, t.change, status, t.emp, t.manager, t.detail, t.centre}, received, pay, pick.pending, pick.approve})
			if !open {
				counts[p.Format("2006-01")]++
			}
		}
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].Logged.After(entries[b].Logged) })
	runs := make([]hrRun, 0, hrClosedPeriods)
	for i := len(periods) - 2; i >= 0; i-- {
		p := periods[i]
		runs = append(runs, hrRun{p.Format("January 2006"), p.Format("2006-01"), counts[p.Format("2006-01")]})
	}
	return entries, runs
}
