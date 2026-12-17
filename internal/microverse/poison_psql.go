package microverse

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reSQLTable = regexp.MustCompile(`(?i)\bfrom\s+(?:[a-z_][a-z0-9_]*\s*\.\s*)?["` + "`" + `\[]?([a-z_][a-z0-9_]*)`)
	reSQLLimit = regexp.MustCompile(`(?i)\blimit\s+(\d+)`)
	reSQLCount = regexp.MustCompile(`(?i)\bcount\s*\(`)
)

var poisonPeopleColumns = []string{
	"id", "first_name", "last_name", "email", "phone", "date_of_birth",
	"address_line1", "address_line2", "city", "state", "postal_code", "country",
	"signup_ip", "created_at", "last_login", "status",
}

var poisonCredColumns = []string{
	"id", "email", "username", "password", "password_hash", "hash_type",
	"source", "first_seen", "last_seen", "status",
}

func poisonPersonValues(p poisonPerson) []string {
	return []string{
		strconv.Itoa(p.ID), p.First, p.Last, p.Email, p.Phone, p.DOB,
		p.Addr1, p.Addr2, p.City, p.State, p.Postal, p.Country,
		p.SignupIP, p.Created, p.LastLogin, p.Status,
	}
}

func poisonCredValues(c poisonCredential) []string {
	return []string{
		strconv.Itoa(c.ID), c.Email, c.Username, c.Password, c.PasswordHash,
		c.HashType, c.Source, c.FirstSeen, c.LastSeen, c.Status,
	}
}

func sqlIdent(s string) string {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), `"`+"`"))
	s = strings.TrimPrefix(s, "public.")
	return s
}

// psqlSelectProjection parses the select list and optional table/limit.
func psqlSelectProjection(query string) (cols []string, table string, limit int, hasLimit bool) {
	low := strings.ToLower(query)
	limit = 1000 // like psql, no implicit LIMIT; capped for output sanity
	if m := reSQLLimit.FindStringSubmatch(query); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			limit = n
			hasLimit = true
		}
	}
	if m := reSQLTable.FindStringSubmatch(query); m != nil {
		table = strings.ToLower(m[1])
	}
	sel := ""
	if i := strings.Index(low, "select"); i != -1 {
		rest := query[i+len("select"):]
		if f := strings.Index(strings.ToLower(rest), " from "); f != -1 {
			sel = strings.TrimSpace(rest[:f])
		} else if f := strings.Index(strings.ToLower(rest), " from"); f != -1 {
			sel = strings.TrimSpace(rest[:f])
		}
	}
	sel = strings.TrimSpace(sel)
	if sel == "" || sel == "*" || strings.HasSuffix(sel, ".*") {
		return nil, table, limit, hasLimit
	}
	if strings.HasPrefix(strings.ToLower(sel), "distinct ") {
		sel = strings.TrimSpace(sel[len("distinct "):])
	}
	// Strip simple aliases ("email as e" / "email e") and split on commas.
	for _, part := range strings.Split(sel, ",") {
		name := strings.TrimSpace(part)
		lower := strings.ToLower(name)
		if idx := strings.Index(lower, " as "); idx != -1 {
			name = strings.TrimSpace(name[:idx])
		}
		if fields := strings.Fields(name); len(fields) > 1 {
			name = fields[0]
		}
		name = strings.ToLower(sqlIdent(name))
		if name != "" {
			cols = append(cols, name)
		}
	}
	return cols, table, limit, hasLimit
}

func psqlFormatTable(headers []string, rows [][]string) string {
	if len(headers) == 0 {
		return "(0 rows)\n"
	}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i := range headers {
			if i < len(row) && len(row[i]) > widths[i] {
				widths[i] = len(row[i])
			}
		}
	}
	var b strings.Builder
	// Header: psql uses " col | col " spacing.
	for i := range headers {
		if i > 0 {
			b.WriteString("| ")
		} else {
			b.WriteString(" ")
		}
		fmt.Fprintf(&b, "%-*s", widths[i], headers[i])
		if i == len(headers)-1 {
			b.WriteByte(' ')
		} else {
			b.WriteByte(' ')
		}
	}
	b.WriteByte('\n')
	for i := range headers {
		if i > 0 {
			b.WriteByte('+')
		} else {
			b.WriteByte('-')
		}
		b.WriteString(strings.Repeat("-", widths[i]+2))
		if i == len(headers)-1 {
			b.WriteByte('-')
		}
	}
	b.WriteByte('\n')
	for _, row := range rows {
		for i := range headers {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			if i > 0 {
				b.WriteString("| ")
			} else {
				b.WriteString(" ")
			}
			fmt.Fprintf(&b, "%-*s", widths[i], v)
			if i == len(headers)-1 {
				b.WriteByte(' ')
			} else {
				b.WriteByte(' ')
			}
		}
		b.WriteByte('\n')
	}
	if len(rows) == 1 {
		b.WriteString("(1 row)\n")
	} else {
		fmt.Fprintf(&b, "(%d rows)\n", len(rows))
	}
	return b.String()
}

func psqlProject(columns, wanted []string, values []string) ([]string, []string) {
	if len(wanted) == 0 {
		return columns, values
	}
	var hdr, out []string
	for _, w := range wanted {
		for i, c := range columns {
			if c == w {
				hdr = append(hdr, c)
				if i < len(values) {
					out = append(out, values[i])
				} else {
					out = append(out, "")
				}
				break
			}
		}
	}
	return hdr, out
}

func (d *poisonDataset) psqlPeople(query string, wanted []string, limit int) string {
	hdr := poisonPeopleColumns
	if len(wanted) > 0 {
		hdr, _ = psqlProject(poisonPeopleColumns, wanted, nil)
		if len(hdr) == 0 {
			return psqlFormatTable(wanted, nil)
		}
	}
	rows := queryTableRows(query, wanted, poisonPeopleColumns, len(d.people),
		func(i int) []string { return poisonPersonValues(d.people[i]) }, limit)
	return psqlFormatTable(hdr, rows)
}

func (d *poisonDataset) psqlCredentials(query string, wanted []string, limit int) string {
	hdr := poisonCredColumns
	if len(wanted) > 0 {
		hdr, _ = psqlProject(poisonCredColumns, wanted, nil)
		if len(hdr) == 0 {
			return psqlFormatTable(wanted, nil)
		}
	}
	rows := queryTableRows(query, wanted, poisonCredColumns, len(d.creds),
		func(i int) []string { return poisonCredValues(d.creds[i]) }, limit)
	return psqlFormatTable(hdr, rows)
}

// --- minimal SQL query evaluation (WHERE / ORDER BY / OFFSET / DISTINCT) ---

var (
	reSQLAnd    = regexp.MustCompile(`(?i)\s+and\s+`)
	reSQLOrder  = regexp.MustCompile(`(?i)\border\s+by\s+["` + "`" + `]?([a-z_][a-z0-9_]*)["` + "`" + `]?(?:\s+(asc|desc))?`)
	reSQLOffset = regexp.MustCompile(`(?i)\boffset\s+(\d+)`)
)

type sqlCondition struct {
	col  int
	kind int // 0 = eq, 1 = ne, 2 = like, 3 = null, 4 = not null
	val  string
	neg  bool
	re   *regexp.Regexp
}

func sqlColumnIndex(columns []string, name string) int {
	name = strings.ToLower(sqlIdent(name))
	for i, c := range columns {
		if c == name {
			return i
		}
	}
	return -1
}

func likeRegex(pattern string, caseInsensitive bool) *regexp.Regexp {
	var b strings.Builder
	if caseInsensitive {
		b.WriteString("(?i)")
	}
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

func parseSQLConditions(query string, columns []string) []sqlCondition {
	low := strings.ToLower(query)
	wi := strings.Index(low, " where ")
	if wi == -1 {
		return nil
	}
	rest := query[wi+len(" where "):]
	lrest := strings.ToLower(rest)
	cut := len(rest)
	for _, kw := range []string{" order by ", " group by ", " limit ", " offset ", " having ", " union ", ";"} {
		if idx := strings.Index(lrest, kw); idx != -1 && idx < cut {
			cut = idx
		}
	}
	rest = strings.TrimSpace(rest[:cut])
	if rest == "" {
		return nil
	}
	var out []sqlCondition
	for _, part := range reSQLAnd.Split(rest, -1) {
		p := strings.TrimSpace(part)
		for strings.HasPrefix(p, "(") && strings.HasSuffix(p, ")") {
			p = strings.TrimSpace(p[1 : len(p)-1])
		}
		pl := strings.ToLower(p)
		if p == "" {
			continue
		}
		// IS [NOT] NULL
		if idx := strings.Index(pl, " is "); idx != -1 {
			col := sqlColumnIndex(columns, strings.TrimSpace(p[:idx]))
			if col < 0 {
				continue
			}
			kind := 3
			if strings.Contains(pl[idx:], "not null") {
				kind = 4
			}
			out = append(out, sqlCondition{col: col, kind: kind})
			continue
		}
		// [NOT] (I)LIKE 'pattern'
		likeOp := ""
		likePos := -1
		for _, op := range []string{" not ilike ", " ilike ", " not like ", " like "} {
			if idx := strings.Index(pl, op); idx != -1 {
				likeOp = op
				likePos = idx
				break
			}
		}
		if likePos != -1 {
			col := sqlColumnIndex(columns, strings.TrimSpace(p[:likePos]))
			if col < 0 {
				continue
			}
			val := strings.TrimSpace(p[likePos+len(likeOp):])
			val = strings.TrimSpace(val)
			if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
				val = strings.ReplaceAll(val[1:len(val)-1], "''", "'")
			}
			ci := strings.Contains(likeOp, "ilike")
			out = append(out, sqlCondition{col: col, kind: 2, val: val, neg: strings.Contains(likeOp, "not "), re: likeRegex(val, ci)})
			continue
		}
		// = / != / <>
		opIdx, opLen, kind := -1, 0, 0
		for _, op := range []string{"!=", "<>"} {
			if idx := strings.Index(p, op); idx != -1 {
				opIdx, opLen, kind = idx, len(op), 1
				break
			}
		}
		if opIdx == -1 {
			if idx := strings.Index(p, "="); idx != -1 {
				opIdx, opLen, kind = idx, 1, 0
			}
		}
		if opIdx == -1 {
			continue
		}
		col := sqlColumnIndex(columns, strings.TrimSpace(p[:opIdx]))
		if col < 0 {
			continue
		}
		val := strings.TrimSpace(p[opIdx+opLen:])
		if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
			val = strings.ReplaceAll(val[1:len(val)-1], "''", "'")
		}
		out = append(out, sqlCondition{col: col, kind: kind, val: val})
	}
	return out
}

func matchSQLConditions(conds []sqlCondition, values []string) bool {
	for _, c := range conds {
		v := ""
		if c.col < len(values) {
			v = values[c.col]
		}
		switch c.kind {
		case 0:
			if v != c.val {
				return false
			}
		case 1:
			if v == c.val {
				return false
			}
		case 2:
			ok := c.re != nil && c.re.MatchString(v)
			if c.neg {
				ok = !ok
			}
			if !ok {
				return false
			}
		case 3:
			if v != "" {
				return false
			}
		case 4:
			if v == "" {
				return false
			}
		}
	}
	return true
}

func queryTableRows(query string, wanted, columns []string, n int, valuesAt func(int) []string, limit int) [][]string {
	conds := parseSQLConditions(query, columns)
	low := strings.ToLower(query)
	orderIdx := -1
	orderDesc := false
	if m := reSQLOrder.FindStringSubmatch(query); m != nil {
		orderIdx = sqlColumnIndex(columns, m[1])
		orderDesc = len(m) > 2 && strings.EqualFold(m[2], "desc")
	}
	offset := 0
	if m := reSQLLengthOffset(query); m != nil {
		offset, _ = strconv.Atoi(m[1])
	}
	distinct := strings.Contains(low, "select distinct ") || strings.HasPrefix(strings.TrimSpace(low), "distinct ")
	// Distinguish project-list DISTINCT: keep it simple by checking after select.
	if !distinct {
		if i := strings.Index(low, "select"); i != -1 {
			after := strings.TrimSpace(low[i+len("select"):])
			distinct = strings.HasPrefix(after, "distinct ")
		}
	}
	// Fast path: no filtering/sorting/offset/distinct — only project limit rows.
	if len(conds) == 0 && orderIdx < 0 && offset == 0 && !distinct {
		rows := make([][]string, 0, limit)
		for i := 0; i < n && len(rows) < limit; i++ {
			vals := valuesAt(i)
			_, row := psqlProject(columns, wanted, vals)
			rows = append(rows, row)
		}
		return rows
	}
	var indices []int
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		vals := valuesAt(i)
		if !matchSQLConditions(conds, vals) {
			continue
		}
		if distinct {
			keyVals := vals
			if len(wanted) > 0 {
				_, keyVals = psqlProject(columns, wanted, vals)
			}
			key := strings.Join(keyVals, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		indices = append(indices, i)
	}
	if orderIdx >= 0 {
		sort.SliceStable(indices, func(i, j int) bool {
			a := valuesAt(indices[i])[orderIdx]
			b := valuesAt(indices[j])[orderIdx]
			ai, ea := strconv.ParseInt(a, 10, 64)
			bi, eb := strconv.ParseInt(b, 10, 64)
			less := false
			if ea == nil && eb == nil {
				less = ai < bi
			} else {
				less = a < b
			}
			if orderDesc {
				return !less && a != b
			}
			return less
		})
	}
	if offset > len(indices) {
		offset = len(indices)
	}
	indices = indices[offset:]
	if len(indices) > limit {
		indices = indices[:limit]
	}
	rows := make([][]string, 0, len(indices))
	for _, idx := range indices {
		_, row := psqlProject(columns, wanted, valuesAt(idx))
		rows = append(rows, row)
	}
	return rows
}

func reSQLLengthOffset(query string) []string {
	return reSQLOffset.FindStringSubmatch(query)
}

func (d *poisonDataset) countPeopleWhere(query string) int {
	conds := parseSQLConditions(query, poisonPeopleColumns)
	if len(conds) == 0 {
		return d.count
	}
	n := 0
	for i := range d.people {
		if matchSQLConditions(conds, poisonPersonValues(d.people[i])) {
			n++
		}
	}
	return n
}

func (d *poisonDataset) countCredsWhere(query string) int {
	conds := parseSQLConditions(query, poisonCredColumns)
	if len(conds) == 0 {
		return d.count
	}
	n := 0
	for i := range d.creds {
		if matchSQLConditions(conds, poisonCredValues(d.creds[i])) {
			n++
		}
	}
	return n
}

// tsvPeople / tsvCredentials render ClickHouse's default TabSeparated layout
// for the same per-world corpus used by psql and the exported files.
func (d *poisonDataset) tsvPeople(limit int, header bool) string {
	var b strings.Builder
	if header {
		b.WriteString(strings.Join(poisonPeopleColumns, "\t") + "\n")
	}
	for i, p := range d.people {
		if i >= limit {
			break
		}
		b.WriteString(strings.Join(poisonPersonValues(p), "\t") + "\n")
	}
	return b.String()
}

func (d *poisonDataset) tsvCredentials(limit int, header bool) string {
	var b strings.Builder
	if header {
		b.WriteString(strings.Join(poisonCredColumns, "\t") + "\n")
	}
	for i, c := range d.creds {
		if i >= limit {
			break
		}
		b.WriteString(strings.Join(poisonCredValues(c), "\t") + "\n")
	}
	return b.String()
}
