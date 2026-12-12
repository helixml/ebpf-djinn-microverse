package microverse

import (
	"time"
)

// Closed payroll runs are immutable. Keep them distinct from the open queue.
type hrRun struct {
	Period string
	Date   string
	Count  int
}
type hrEntry struct {
	hrCase
	Logged, Pay time.Time
}

func hrRegister(now, payday time.Time) ([]hrEntry, []hrRun) {
	var entries []hrEntry
	for _, c := range hrCases {
		entries = append(entries, hrEntry{c, now.AddDate(0, 0, -c.Days), payday})
	}
	var runs []hrRun
	for _, c := range closedCases {
		date, _ := time.Parse("2006-01-02", c.received)
		pay := hrPayday(date.Year(), date.Month())
		if !date.Before(pay) {
			pay = hrPayday(date.Year(), date.Month()+1)
		}
		if !pay.Before(payday) {
			continue
		}
		period := pay.Format("January 2006")
		if len(runs) == 0 || period != runs[len(runs)-1].Period {
			runs = append(runs, hrRun{period, pay.Format("2006-01"), 0})
		}
		runs[len(runs)-1].Count++
		entries = append(entries, hrEntry{hrCase{c.ref, c.name, c.team, c.office, c.change, "Approved", int(now.Sub(date).Hours() / 24), c.emp, c.manager, c.detail, c.centre}, date, pay})
	}
	return entries, runs
}

var closedCases = []struct{ ref, received, emp, name, team, office, manager, centre, change, detail string }{
	{"4874", "2026-11-19", "11742", "Rowan Kemp", "Facilities", "Leeds", "S. Evans", "FAC-167", "Overtime", "6 hours building access cover, standard rate"},
	{"4862", "2026-11-17", "10835", "Eleanor Price", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Hours amendment", "Reduce weekly hours to 32 from 1 November"},
	{"4859", "2026-11-17", "08662", "James Cooper", "Finance", "London", "Priya Patel", "FIN-140", "Professional subscription", "Reimburse annual membership GBP 164"},
	{"4822", "2026-11-04", "10387", "Alice Okafor", "Sales", "London", "Louise Webb", "SAL-202", "Allowance adjustment", "Remove temporary travel allowance"},
	{"4816", "2026-11-03", "07758", "Tom Fletcher", "Operations", "Leeds", "J. Harding", "OPS-210", "Shift premium", "Apply night shift supplement for 11 shifts"},
	{"4801", "2026-10-29", "09276", "Sara Khan", "Operations", "Leeds", "J. Harding", "OPS-210", "Hours amendment", "Phased return, 18 hours per week for four weeks"},
	{"4782", "2026-10-16", "10104", "Aidan Walker", "Engineering", "Bristol", "Gavin Woods", "ENG-418", "On call", "Two weekend rotations at GBP 135 per rotation"},
	{"4778", "2026-10-15", "10987", "Hannah Brooks", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Contract extension", "Extend secondment through January"},
	{"4740", "2026-10-02", "06511", "Leila Atkins", "Facilities", "Leeds", "S. Evans", "FAC-167", "Cost centre transfer", "Allocate site cover to FAC-167"},
	{"4707", "2026-09-22", "08112", "William Grant", "Finance", "London", "Priya Patel", "FIN-118", "Hours amendment", "Move to 0.8 FTE following flexible working review"},
	{"4690", "2026-09-18", "07184", "Marcus Reed", "Sales", "London", "Louise Webb", "SAL-202", "Mileage correction", "September mileage underpayment GBP 42.75"},
	{"4687", "2026-09-18", "11414", "Zoe Marsh", "Operations", "Leeds", "J. Harding", "OPS-210", "Overtime", "Stocktake cover, 4.5 hours at time and a half"},
	{"4661", "2026-09-11", "09771", "Robin Ellis", "Engineering", "Bristol", "Gavin Woods", "ENG-410", "On call", "August duty rota, three weekday shifts"},
	{"4653", "2026-09-08", "06940", "Fiona West", "Customer Support", "Bristol", "Amir Roy", "CS-026", "Return to work", "Restore full-time hours from 7 September"},
	{"4616", "2026-08-27", "08210", "Neal Morris", "Sales", "London", "Louise Webb", "SAL-202", "Commission adjustment", "Reconcile July renewals, additional GBP 317.50"},
	{"4591", "2026-08-17", "10713", "Tara Hughes", "Facilities", "Leeds", "S. Evans", "FAC-167", "Contract extension", "Temporary cover extended to 30 November"},
	{"4577", "2026-08-12", "11307", "Peter Lang", "Finance", "Bristol", "Priya Patel", "FIN-140", "Hours amendment", "30 hours across four days"},
}
