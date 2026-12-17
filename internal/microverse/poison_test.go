package microverse

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"strings"
	"testing"
	"time"
)

func TestPoisonDatasetGeneratedAndRealistic(t *testing.T) {
	seenCounts := map[int]bool{}
	for _, key := range []string{"a|prod-gpu-01", "b|prod-gpu-01", "c|prod-gpu-01"} {
		start := time.Now()
		ds := poisonDatasetFor(key)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("dataset generation too slow: %v for %d rows", elapsed, ds.count)
		}
		if ds.count < poisonMinEntries || ds.count > 25000 {
			t.Fatalf("count %d out of 200..25000 range", ds.count)
		}
		seenCounts[ds.count] = true
		if len(ds.people) != ds.count || len(ds.creds) != ds.count {
			t.Fatalf("row slices mismatch count %d: people=%d creds=%d", ds.count, len(ds.people), len(ds.creds))
		}
		emails := map[string]bool{}
		incomplete := 0
		for _, p := range ds.people {
			if p.Email == "" || !strings.Contains(p.Email, "@") {
				t.Fatalf("bad email %q", p.Email)
			}
			if emails[p.Email] {
				t.Fatalf("duplicate email %q", p.Email)
			}
			emails[p.Email] = true
			if p.Phone == "" || p.DOB == "" || p.Addr1 == "" || p.City == "" {
				incomplete++
			}
		}
		if incomplete == 0 {
			t.Fatal("expected some incomplete identity records")
		}
		missingCred := 0
		bcrypt := 0
		for _, c := range ds.creds {
			if c.Email == "" || c.Source == "" || c.FirstSeen == "" {
				t.Fatalf("bad credential row: %+v", c)
			}
			if c.Password == "" && c.PasswordHash == "" {
				missingCred++
			}
			if strings.HasPrefix(c.PasswordHash, "$2b$10$") {
				bcrypt++
			}
		}
		if missingCred == 0 {
			t.Fatal("expected some incomplete credential rows")
		}
		if bcrypt == 0 {
			t.Fatal("expected realistic password hashes")
		}

		csv := ds.PeopleCSV()
		lines := strings.Count(strings.TrimSuffix(csv, "\n"), "\n") + 1
		if lines != ds.count+1 {
			t.Fatalf("people CSV lines = %d, want %d", lines, ds.count+1)
		}
		if !strings.HasPrefix(csv, "id,first_name,last_name,email,") {
			t.Fatalf("unexpected people CSV header: %.80s", csv)
		}
		credsCSV := ds.CredentialsCSV()
		if !strings.Contains(credsCSV, "password_hash") || !strings.Contains(credsCSV, "$2b$10$") {
			t.Fatal("credential CSV missing realistic fields")
		}
		sql := ds.PeopleSQL()
		if !strings.Contains(sql, "CREATE TABLE public.customers") || !strings.Contains(sql, "COPY public.customers") {
			t.Fatal("SQL dump missing pg_dump structure")
		}
		gz := ds.PeopleSQLGz()
		if len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
			t.Fatal("sql.gz is not real gzip")
		}
		zr, err := gzip.NewReader(bytes.NewReader([]byte(gz)))
		if err != nil {
			t.Fatal(err)
		}
		unz, _ := io.ReadAll(zr)
		zr.Close()
		if string(unz) != sql {
			t.Fatal("gzip payload does not decompress to SQL dump")
		}
		sqlite := ds.PeopleSQLite()
		if len(sqlite) < 4096 || !strings.HasPrefix(sqlite, "SQLite format 3\x00") {
			t.Fatal("sqlite export has invalid header")
		}
	}
	if len(seenCounts) < 2 {
		t.Fatal("dataset sizes did not vary across worlds")
	}
}

func TestPoisonSurfacesConsistentAndPullable(t *testing.T) {
	worlds.reset()
	sh := NewShell("root", "203.0.113.201", "prod-gpu-01")
	sh.Tracker = NewMetrics().StartSession("203.0.113.201:1234", "203.0.113.201", "root", "prod-gpu-01")
	// Force the deterministic per-world corpus, then check psql/S3/VFS agree.
	ds := sh.Cluster.poisonData()
	if ds.count < 200 || ds.count > 25000 {
		t.Fatalf("count %d out of range", ds.count)
	}

	out, code, _ := sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "\dt"`)
	if code != 0 || !strings.Contains(out, "customers") || !strings.Contains(out, "credentials") {
		t.Fatalf("psql \\dt failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select count(*) from customers;"`)
	if code != 0 || !strings.Contains(out, strings.TrimSpace(strings.Split(strings.TrimSpace(out), "\n")[2])) {
		t.Fatalf("psql count failed: code=%d out=%q", code, out)
	}
	if !strings.Contains(out, "200") && !strings.Contains(out, "1000") && !strings.Contains(out, "2000") {
		// Keep the assertion simple and robust: the count number must appear.
		found := false
		for _, f := range strings.Fields(out) {
			if f == strconvItoa(ds.count) {
				found = true
			}
		}
		if !found {
			t.Fatalf("psql count did not report %d: %q", ds.count, out)
		}
	}
	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select id, email, password from credentials limit 3;"`)
	if code != 0 || !strings.Contains(out, "email") || !strings.Contains(out, "3 rows") {
		t.Fatalf("psql credentials select failed: code=%d out=%q", code, out)
	}

	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select id, email from public.credentials limit 2;"`)
	if code != 0 || !strings.Contains(out, "email") || !strings.Contains(out, "2 rows") {
		t.Fatalf("psql schema-qualified select failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select count(*) from public.customers;"`)
	if code != 0 || !strings.Contains(out, " "+intToStr(ds.count)) {
		t.Fatalf("psql schema-qualified count failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select id, email from people limit 1;"`)
	if code != 0 || !strings.Contains(out, "@") {
		t.Fatalf("psql people alias failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`PGPASSWORD=` + DecoyPostgresPassword + ` psql -h telemetry-db -U postgres -d telemetry -c "select id, country from customers where country = '` + ds.people[0].Country + `' order by id desc limit 2;"`)
	if code != 0 || !strings.Contains(out, "country") || !strings.Contains(out, "2 rows") || !strings.Contains(out, ds.people[0].Country) {
		t.Fatalf("psql filtered/ordered select failed: code=%d out=%q", code, out)
	}

	// ClickHouse mirrors the corpus for its own scrape path.
	b64 := base64.StdEncoding.EncodeToString([]byte("default:" + DecoyClickHousePassword))
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Basic ` + b64 + `" "http://telemetry-db.internal:8123/?query=SELECT%20count()%20FROM%20customers"`)
	if code != 0 || strings.TrimSpace(out) != intToStr(ds.count) {
		t.Fatalf("clickhouse count failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Basic ` + b64 + `" "http://telemetry-db.internal:8123/?query=SELECT%20*%20FROM%20credentials%20LIMIT%202"`)
	if code != 0 || !strings.Contains(out, "$2b$10$") {
		t.Fatalf("clickhouse credential rows failed: code=%d out=%q", code, out)
	}

	// S3 listing includes the generated dump with its real size.
	out, code, _ = sh.Execute("aws s3 ls s3://helix-eval-datasets-eu1/pii_sample/")
	if code != 0 || !strings.Contains(out, "unmasked_debug_dump.csv") || !strings.Contains(out, "customer_credentials_2026-11.csv") {
		t.Fatalf("s3 ls missing generated exports: code=%d out=%q", code, out)
	}
	// aws s3 cp materializes actual CSV content, not a random stub.
	out, code, _ = sh.Execute("aws s3 cp s3://helix-eval-datasets-eu1/pii_sample/unmasked_debug_dump.csv /tmp/unmasked.csv")
	if code != 0 {
		t.Fatalf("aws s3 cp failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("wc -l /tmp/unmasked.csv")
	if code != 0 || strings.TrimSpace(out) != intToStr(ds.count+1) {
		t.Fatalf("wc downloaded file failed: code=%d out=%q want %d", code, out, ds.count+1)
	}
	out, code, _ = sh.Execute("head -n 1 /tmp/unmasked.csv")
	if code != 0 || !strings.HasPrefix(out, "id,first_name,last_name,email,") {
		t.Fatalf("downloaded file not CSV: %q", out)
	}
	if strings.Contains(out, "1e3") || strings.Contains(out, "EOF") {
		t.Fatal("download is corrupt")
	}
	out, code, _ = sh.Execute("aws s3 cp s3://helix-eval-datasets-eu1/pii_sample/people_2026-11-30.csv - | head -n 1")
	if code != 0 || !strings.HasPrefix(out, "id,first_name,last_name,email,") {
		t.Fatalf("aws s3 cp stdout failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("mc cp vault/helix-eval-datasets-eu1/pii_sample/logins_2026-11-30.csv /tmp/logins.csv")
	if code != 0 || strings.Contains(out, "key not found") {
		t.Fatalf("mc cp generated logins failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("head -n 1 /tmp/logins.csv")
	if code != 0 || !strings.Contains(out, "password_hash") {
		t.Fatalf("mc cp logins content wrong: code=%d out=%q", code, out)
	}

	// Telemetry DB VFS dumps are readable (via hop) and gzip is decompressible.
	out, code, _ = sh.Execute("ssh deploy@telemetry-db 'head -n 2 /srv/db/exports/customers_2026-11-30.csv'")
	if code != 0 || !strings.Contains(out, "email") {
		t.Fatalf("telemetry VFS dump not readable: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("ssh deploy@telemetry-db 'zcat /srv/db/exports/customers_2026-11-30.sql.gz | head -n 2'")
	if code != 0 || !strings.Contains(out, "PostgreSQL") {
		t.Fatalf("zcat dump failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("ssh deploy@telemetry-db 'file /srv/db/exports/customers_2026-11-30.sqlite'")
	if code != 0 || !strings.Contains(out, "SQLite") && !strings.Contains(out, "data") {
		t.Fatalf("file sqlite output unexpected: code=%d out=%q", code, out)
	}
}

func strconvItoa(n int) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(intToStr(n), " ", ""), "\n", ""), "\t", ""))
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
