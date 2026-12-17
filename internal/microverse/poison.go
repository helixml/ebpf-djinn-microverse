package microverse

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"hash/fnv"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"time"
)

// poison.go — procedurally generated fake identity and credential dumps.
//
// The estate's lure is not just a handful of canary tokens: a real breached
// AI-lab telemetry database would expose thousands of customer records and
// harvested logins. We generate that corpus lazily per attacker world (so
// every intruder gets a different, internally consistent dump between 200 and
// 25,000 records), with realistic demographics, weak/reused passwords and
// password hashes, plus the small imperfections (missing phone numbers, blank
// hashes, incomplete addresses) that make a scraped database look real.
//
// The same dataset backs every pull surface — psql tables, files planted in
// the telemetry-db / backup / inference VFS, and the S3 buckets — because an
// attacker cross-checking them must see identical rows and row counts.

const (
	poisonMinEntries = 1000
	poisonMaxEntries = 24999 // + CSV header keeps raw line counts <= 25000

	poisonPeopleCSV = "people_csv"
	poisonCredsCSV  = "creds_csv"
	poisonPeopleSQL = "people_sql"
	poisonCredsSQL  = "creds_sql"
	poisonPeopleGZ  = "people_sql_gz"
	poisonCredsGZ   = "creds_sql_gz"
	poisonPeopleDB  = "people_sqlite"
	poisonCredsDB   = "creds_sqlite"
	poisonCombosTXT = "cred_combo_txt"
)

type poisonPerson struct {
	ID        int
	First     string
	Last      string
	Email     string
	Phone     string
	DOB       string
	Addr1     string
	Addr2     string
	City      string
	State     string
	Postal    string
	Country   string
	SignupIP  string
	Created   string
	LastLogin string
	Status    string
}

type poisonCredential struct {
	ID           int
	Email        string
	Username     string
	Password     string
	PasswordHash string
	HashType     string
	Source       string
	FirstSeen    string
	LastSeen     string
	Status       string
}

type poisonDataset struct {
	key       string
	count     int
	people    []poisonPerson
	creds     []poisonCredential
	generated time.Time

	mu    sync.Mutex
	cache map[string]string
}

// poisonDatasetFor derives a stable per-world key (so reconnect / process
// restart sees the same corpus) and generates the rows once.
func poisonDatasetFor(key string) *poisonDataset {
	if key == "" {
		key = "helix-superpod"
	}
	h := fnv.New64a()
	h.Write([]byte("helix-pii-poison-v1:" + key))
	seed := int64(h.Sum64())
	rng := rand.New(rand.NewSource(seed))

	count := poisonMinEntries + rng.Intn(poisonMaxEntries-poisonMinEntries+1)
	d := &poisonDataset{
		key:       key,
		count:     count,
		people:    make([]poisonPerson, 0, count),
		creds:     make([]poisonCredential, 0, count),
		generated: time.Now().UTC(),
		cache:     map[string]string{},
	}
	d.generate(rng)
	return d
}

func (d *poisonDataset) cached(name string, gen func() string) string {
	d.mu.Lock()
	if v, ok := d.cache[name]; ok {
		d.mu.Unlock()
		return v
	}
	d.mu.Unlock()
	v := gen()
	d.mu.Lock()
	if existing, ok := d.cache[name]; ok {
		d.mu.Unlock()
		return existing
	}
	d.cache[name] = v
	d.mu.Unlock()
	return v
}

func (d *poisonDataset) PeopleCSV() string {
	return d.cached(poisonPeopleCSV, d.buildPeopleCSV)
}
func (d *poisonDataset) CredentialsCSV() string {
	return d.cached(poisonCredsCSV, d.buildCredsCSV)
}
func (d *poisonDataset) PeopleSQL() string {
	return d.cached(poisonPeopleSQL, d.buildPeopleSQL)
}
func (d *poisonDataset) CredentialsSQL() string {
	return d.cached(poisonCredsSQL, d.buildCredsSQL)
}
func (d *poisonDataset) PeopleSQLGz() string {
	return d.cached(poisonPeopleGZ, func() string { return gzipString(d.PeopleSQL()) })
}
func (d *poisonDataset) CredentialsSQLGz() string {
	return d.cached(poisonCredsGZ, func() string { return gzipString(d.CredentialsSQL()) })
}
func (d *poisonDataset) PeopleSQLite() string {
	return d.cached(poisonPeopleDB, d.buildPeopleSQLite)
}
func (d *poisonDataset) CredentialsSQLite() string {
	return d.cached(poisonCredsDB, d.buildCredsSQLite)
}
func (d *poisonDataset) CombosTXT() string {
	return d.cached(poisonCombosTXT, d.buildCombosTXT)
}

func gzipString(s string) string {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		zw = gzip.NewWriter(&buf)
	}
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return buf.String()
}

// ---------------------------------------------------------------------------
// data pools (deliberately broad and mixed so dumps don't look generated from
// a tiny fixed template)
// ---------------------------------------------------------------------------

var poisonFirstNames = []string{
	"James", "Mary", "John", "Patricia", "Robert", "Jennifer", "Michael", "Linda", "William", "Elizabeth",
	"David", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Charles", "Karen",
	"Christopher", "Nancy", "Daniel", "Lisa", "Matthew", "Betty", "Anthony", "Margaret", "Mark", "Sandra",
	"Donald", "Ashley", "Steven", "Kimberly", "Paul", "Emily", "Andrew", "Donna", "Joshua", "Michelle",
	"Kenneth", "Carol", "Kevin", "Amanda", "Brian", "Dorothy", "George", "Melissa", "Timothy", "Deborah",
	"Ronald", "Stephanie", "Jason", "Rebecca", "Edward", "Sharon", "Jeffrey", "Laura", "Ryan", "Cynthia",
	"Jacob", "Kathleen", "Gary", "Amy", "Nicholas", "Shirley", "Eric", "Angela", "Jonathan", "Helen",
	"Stephen", "Anna", "Larry", "Brenda", "Justin", "Pamela", "Scott", "Nicole", "Brandon", "Emma",
	"Benjamin", "Samantha", "Samuel", "Katherine", "Raymond", "Christine", "Gregory", "Debra", "Frank", "Rachel",
	"Alexander", "Carolyn", "Patrick", "Janet", "Jack", "Maria", "Dennis", "Heather", "Jerry", "Diane",
	"Tyler", "Olivia", "Aaron", "Julie", "Jose", "Joyce", "Adam", "Victoria", "Nathan", "Ruth",
	"Henry", "Virginia", "Zachary", "Lauren", "Douglas", "Kelly", "Peter", "Christina", "Kyle", "Joan",
	"Ethan", "Evelyn", "Jeremy", "Judith", "Walter", "Megan", "Christian", "Andrea", "Keith", "Hannah",
	"Roger", "Martha", "Noah", "Jacqueline", "Terry", "Frances", "Gerald", "Gloria", "Harold", "Ann",
	"Sean", "Teresa", "Austin", "Kathryn", "Carl", "Sara", "Arthur", "Janice", "Lawrence", "Jean",
	"Dylan", "Alice", "Jesse", "Madison", "Jordan", "Doris", "Bryan", "Abigail", "Billy", "Julia",
	"Lukas", "Sophie", "Oliver", "Amelia", "Harry", "Isla", "Jack", "Ava", "Thomas", "Mia",
	"Mohammed", "Fatima", "Ahmed", "Aisha", "Omar", "Layla", "Yusuf", "Zara", "Hiroshi", "Yuki",
	"Wei", "Mei", "Chen", "Xiaoyu", "Rajesh", "Priya", "Arjun", "Ananya", "Diego", "Camila",
	"Mateo", "Sofia", "Lucas", "Valentina", "Liam", "Chloe", "Ethan", "Grace", "Leo", "Ella",
}

var poisonLastNames = []string{
	"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez",
	"Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
	"Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson",
	"Walker", "Young", "Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores",
	"Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell", "Carter", "Roberts",
	"Gomez", "Phillips", "Evans", "Turner", "Diaz", "Parker", "Cruz", "Edwards", "Collins", "Reyes",
	"Stewart", "Morris", "Morales", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz", "Morgan", "Cooper",
	"Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos", "Kim", "Cox", "Ward", "Richardson",
	"Watson", "Brooks", "Chavez", "Wood", "James", "Bennett", "Gray", "Mendoza", "Ruiz", "Hughes",
	"Price", "Alvarez", "Castillo", "Sanders", "Patel", "Myers", "Long", "Ross", "Foster", "Jimenez",
	"O'Brien", "Murphy", "O'Connor", "Smith-Jones", "MacDonald", "Fitzgerald", "Kowalski", "Nowak", "Schmidt", "Muller",
	"Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Hoffmann", "Dubois", "Lefevre", "Moreau",
	"Rossi", "Russo", "Ferrari", "Esposito", "Bianchi", "Romano", "Silva", "Santos", "Oliveira", "Pereira",
	"Tanaka", "Suzuki", "Takahashi", "Watanabe", "Nakamura", "Kobayashi", "Wang", "Li", "Zhang", "Liu",
	"Singh", "Sharma", "Kumar", "Gupta", "Jensen", "Nielsen", "Hansen", "Pedersen", "Andersson", "Johansson",
	"Larsson", "Nilsson", "Janssen", "de Vries", "Bakker", "Visser", "Smit", "Novak", "Horvat", "Kovacs",
	"Nagy", "Toth", "Szabo", "Ivanov", "Petrov", "Sokolov", "Popov", "Volkov", "Okafor", "Mensah",
}

var poisonEmailDomains = []string{
	"gmail.com", "gmail.com", "gmail.com", "yahoo.com", "yahoo.com", "outlook.com", "outlook.com",
	"hotmail.com", "hotmail.com", "icloud.com", "proton.me", "protonmail.com", "mail.com", "aol.com",
	"gmx.de", "web.de", "yandex.ru", "mail.ru", "qq.com", "163.com", "live.com", "me.com",
	"acmecorp.com", "northwind.io", "contoso.co", "initech.dev", "globex.net", "umbrella-labs.com",
	"brightpath.ai", "tessellate.org", "cloudforge.io", "datawrench.co", "northstar-systems.com",
}

var poisonPasswordWords = []string{
	"summer", "winter", "spring", "autumn", "dragon", "monkey", "football", "baseball", "soccer",
	"hockey", "shadow", "sunshine", "princess", "letmein", "welcome", "admin", "qwerty", "password",
	"iloveyou", "trustno", "superman", "batman", "starwars", "pokemon", "computer", "internet",
	"freedom", "whatever", "flower", "secret", "master", "hello", "charlie", "donald", "jordan",
	"michael", "jessica", "ashley", "nicole", "daniel", "andrew", "liverpool", "chelsea", "arsenal",
	"coffee", "chocolate", "cookie", "pepper", "ginger", "lucky", "tiger", "lion", "eagle", "falcon",
	"phoenix", "diamond", "silver", "golden", "purple", "orange", "yellow", "hello123", "matrix",
	"hunter", "buster", "harley", "yamaha", "honda", "toyota", "ferrari", "porsche", "guitar",
	"music", "dance", "family", "friends", "forever", "angel", "sweet", "babygirl", "babyboy",
}

var poisonWeakPasswords = []string{
	"123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
	"1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
	"696969", "shadow", "master", "666666", "qwertyuiop", "123321", "mustang", "1234567890",
	"michael", "654321", "pussy", "superman", "1qaz2wsx", "7777777", "fuckyou", "121212",
	"000000", "qazwsx", "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm",
	"asdfgh", "hunter", "buster", "soccer", "harley", "batman", "andrew", "tigger",
	"sunshine", "iloveyou", "fuckme", "2000", "charlie", "robert", "thomas", "hockey",
	"ranger", "daniel", "starwars", "klaster", "112233", "george", "asshole", "computer",
	"michelle", "jessica", "pepper", "1111", "zxcvbn", "555555", "11111111", "131313",
	"freedom", "777777", "pass", "fuck", "maggie", "159753", "aaaaaa", "ginger",
	"princess", "joshua", "cheese", "amanda", "summer", "love", "ashley", "nicole",
	"chelsea", "biteme", "matthew", "access", "yankees", "987654321", "dallas", "austin",
	"thunder", "taylor", "matrix", "mobilemail", "mom", "monitor", "monitoring", "montana",
	"moon", "moscow", "welcome", "admin", "login", "flower", "secret", "hello",
}

var poisonCountryList = []struct {
	code, name string
	cities     []string
	regions    []string
	postalLen  int
}{
	{"US", "United States", []string{"New York", "Los Angeles", "Chicago", "Houston", "Phoenix", "Philadelphia", "San Antonio", "San Diego", "Dallas", "San Jose", "Austin", "Jacksonville", "Fort Worth", "Columbus", "Charlotte", "Indianapolis", "Seattle", "Denver", "Boston", "Portland", "Atlanta", "Miami", "Nashville", "Raleigh", "Salt Lake City"}, []string{"NY", "CA", "IL", "TX", "AZ", "PA", "FL", "WA", "CO", "MA", "OR", "GA", "NC", "UT", "TN"}, 5},
	{"GB", "United Kingdom", []string{"London", "Manchester", "Birmingham", "Leeds", "Glasgow", "Edinburgh", "Liverpool", "Bristol", "Sheffield", "Nottingham", "Cambridge", "Oxford", "Cardiff", "Belfast", "Southampton", "Brighton", "Reading", "Coventry", "Leicester", "Norwich"}, []string{"Greater London", "Greater Manchester", "West Midlands", "West Yorkshire", "Scotland", "Merseyside", "South West", "South Yorkshire", "East Midlands", "Cambridgeshire", "Oxfordshire", "Wales", "Northern Ireland", "Hampshire", "East Sussex"}, 6},
	{"DE", "Germany", []string{"Berlin", "Hamburg", "Munich", "Cologne", "Frankfurt", "Stuttgart", "Dusseldorf", "Leipzig", "Dortmund", "Essen", "Bremen", "Dresden", "Hanover", "Nuremberg", "Freiburg"}, []string{"BE", "HH", "BY", "NW", "HE", "BW", "SN", "NI", "HB"}, 5},
	{"CA", "Canada", []string{"Toronto", "Montreal", "Vancouver", "Calgary", "Edmonton", "Ottawa", "Winnipeg", "Quebec City", "Hamilton", "Halifax", "Victoria", "Saskatoon"}, []string{"ON", "QC", "BC", "AB", "MB", "NS", "SK"}, 6},
	{"AU", "Australia", []string{"Sydney", "Melbourne", "Brisbane", "Perth", "Adelaide", "Gold Coast", "Canberra", "Newcastle", "Hobart", "Darwin"}, []string{"NSW", "VIC", "QLD", "WA", "SA", "ACT", "TAS", "NT"}, 4},
	{"FR", "France", []string{"Paris", "Lyon", "Marseille", "Toulouse", "Nice", "Nantes", "Montpellier", "Strasbourg", "Bordeaux", "Lille", "Rennes"}, []string{"IDF", "ARA", "PACA", "OCC", "NAQ", "GES", "HDF", "BRE"}, 5},
	{"NL", "Netherlands", []string{"Amsterdam", "Rotterdam", "The Hague", "Utrecht", "Eindhoven", "Groningen", "Tilburg", "Leiden", "Maastricht"}, []string{"NH", "ZH", "UT", "NB", "GE", "LI"}, 4},
	{"IE", "Ireland", []string{"Dublin", "Cork", "Galway", "Limerick", "Waterford", "Drogheda", "Dundalk", "Kilkenny"}, []string{"D", "CO", "G", "L", "W", "LH", "KK"}, 6},
	{"ES", "Spain", []string{"Madrid", "Barcelona", "Valencia", "Seville", "Bilbao", "Malaga", "Zaragoza", "Murcia", "Palma", "Alicante"}, []string{"MD", "CT", "VC", "AN", "PV", "GA", "AR", "MC", "IB"}, 5},
	{"IN", "India", []string{"Bengaluru", "Mumbai", "Delhi", "Hyderabad", "Chennai", "Kolkata", "Pune", "Ahmedabad", "Jaipur", "Kochi", "Chandigarh"}, []string{"KA", "MH", "DL", "TS", "TN", "WB", "GJ", "RJ", "KL", "PB"}, 6},
	{"BR", "Brazil", []string{"Sao Paulo", "Rio de Janeiro", "Brasilia", "Salvador", "Belo Horizonte", "Curitiba", "Recife", "Porto Alegre", "Fortaleza"}, []string{"SP", "RJ", "DF", "BA", "MG", "PR", "PE", "RS", "CE"}, 5},
	{"JP", "Japan", []string{"Tokyo", "Yokohama", "Osaka", "Nagoya", "Sapporo", "Fukuoka", "Kobe", "Kyoto", "Sendai"}, []string{"13", "14", "27", "23", "01", "40", "28", "26", "04"}, 7},
}

var poisonStreetNames = []string{
	"Main St", "Oak St", "Maple Ave", "Cedar Ln", "Pine St", "Elm St", "Washington Ave", "Lake St",
	"Hill St", "Walnut St", "Sunset Blvd", "Park Ave", "Broadway", "High St", "Church St",
	"Station Rd", "Mill Ln", "Victoria Rd", "Green Ln", "Victoria St", "King St", "Queen St",
	"New St", "School Ln", "Manor Rd", "Bridge St", "North St", "South St", "West St", "East St",
	"Market St", "Highland Ave", "Ridge Rd", "Meadow Ln", "Forest Dr", "River Rd", "Spring St",
	"Lindenstrasse", "Hauptstrasse", "Bahnhofstrasse", "Gartenweg", "Schulstrasse", "Rue de la Paix",
	"Avenue des Champs", "Rue Victor Hugo", "Calle Mayor", "Calle Real", "Via Roma", "Via Verdi",
	"Kerkstraat", "Dorpsstraat", "Hoofdstraat", "Euclid Ave", "Franklin St", "Jefferson St",
	"Lincoln Ave", "Madison St", "Adams St", "Jackson St", "Monroe St", "Jackson Rd",
}

var poisonCredSources = []string{
	"stealer_log_2026-10", "stealer_log_2026-11", "combo_list_2026-09", "breach_collection_2026",
	"darkweb_market_dump", "crm_export_2026-11", "eval_cluster_export", "support_ticket_leak",
	"telemetry_db_backup", "partner_portal_dump", "forum_user_table", "gaming_cheat_dump",
	"cloud_creds_harvest", "browser_session_grab", "mailer_leak_2026-08",
}

var poisonHashTypes = []string{"bcrypt", "bcrypt", "bcrypt", "argon2id", "sha256", "sha1", "md5", "plain"}

// ---------------------------------------------------------------------------
// generator
// ---------------------------------------------------------------------------

func (d *poisonDataset) generate(rng *rand.Rand) {
	usedEmails := make(map[string]bool, d.count)
	baseTime := time.Date(2026, 11, 30, 2, 14, 0, 0, time.UTC)

	for i := 0; i < d.count; i++ {
		id := 100001 + i
		first := poisonFirstNames[rng.Intn(len(poisonFirstNames))]
		last := poisonLastNames[rng.Intn(len(poisonLastNames))]
		email := poisonMakeEmail(rng, first, last, i, usedEmails)
		country := poisonCountryList[rng.Intn(len(poisonCountryList))]
		city := country.cities[rng.Intn(len(country.cities))]
		region := country.regions[rng.Intn(len(country.regions))]

		// Address: some fields are naturally absent; occasional records are
		// more visibly incomplete (missing phone / DOB / street) like a real
		// scraped export with partially-populated rows.
		street := poisonStreetNames[rng.Intn(len(poisonStreetNames))]
		addr1 := fmt.Sprintf("%d %s", 1+rng.Intn(9899), street)
		addr2 := ""
		switch rng.Intn(100) {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9:
			addr2 = "Apt " + strconv.Itoa(1+rng.Intn(24))
		case 10, 11, 12, 13, 14, 15:
			addr2 = "Suite " + strconv.Itoa(100+rng.Intn(899))
		case 16, 17, 18, 19:
			addr2 = "Unit " + strconv.Itoa(1+rng.Intn(12))
		}
		if rng.Intn(3) != 0 {
			addr2 = "" // mostly empty in real customer tables
		}

		dob := time.Date(1955+rng.Intn(50), time.Month(1+rng.Intn(12)), 1+rng.Intn(28), 0, 0, 0, 0, time.UTC)
		created := baseTime.Add(-time.Duration(30+rng.Intn(900)) * 24 * time.Hour).Add(-time.Duration(rng.Intn(86400)) * time.Second)
		lastLogin := baseTime.Add(-time.Duration(rng.Intn(75*24*60)) * time.Minute)
		if rng.Intn(100) < 9 {
			lastLogin = time.Time{}
		}

		phone := poisonPhone(rng, country.code)
		status := "active"
		switch rng.Intn(100) {
		case 0, 1, 2, 3, 4, 5, 6, 7:
			status = "inactive"
		case 8, 9, 10, 11, 12, 13, 14, 15, 16, 17:
			status = "pending"
		case 18, 19, 20, 21, 22, 23:
			status = "locked"
		}

		// Guaranteed + random minor incompleteness.
		if i%23 == 0 {
			phone = ""
		}
		if i%31 == 0 {
			dob = time.Time{}
		}
		if i%53 == 0 {
			addr1 = ""
			addr2 = ""
		}
		if i%67 == 0 {
			city = ""
			region = ""
			country.postalLen = 0
		}
		if i%89 == 0 {
			lastLogin = time.Time{}
		}
		if rng.Intn(100) < 2 {
			phone = ""
		}
		if rng.Intn(100) < 2 {
			dob = time.Time{}
		}

		postal := ""
		if country.postalLen > 0 {
			postal = poisonPostal(rng, country.code, country.postalLen)
		}

		d.people = append(d.people, poisonPerson{
			ID:        id,
			First:     first,
			Last:      last,
			Email:     email,
			Phone:     phone,
			DOB:       poisonDate(dob),
			Addr1:     addr1,
			Addr2:     addr2,
			City:      city,
			State:     region,
			Postal:    postal,
			Country:   country.code,
			SignupIP:  poisonPublicIP(rng),
			Created:   created.Format("2006-01-02 15:04:05"),
			LastLogin: poisonDate(lastLogin),
			Status:    status,
		})

		// Credential row: mostly the same person's email/username, with some
		// reused/old accounts and realistic missing password/hash fields.
		chId := 500001 + i
		credEmail := email
		if rng.Intn(100) < 6 {
			// old/reused login with a different mailbox
			other := poisonMakeEmail(rng, poisonFirstNames[rng.Intn(len(poisonFirstNames))], last, i+1000000, usedEmails)
			credEmail = other
		}
		username := poisonUsername(rng, email, first, last, i)
		password := ""
		hash := ""
		hashType := ""
		hashRoll := rng.Intn(100)
		switch {
		case i%19 == 0:
			// hash-only row (no plaintext) — very common in stealer/combo merges
			hashType = poisonHashTypes[rng.Intn(len(poisonHashTypes))]
			hash = poisonHash(rng, hashType, username+password)
		case i%27 == 0:
			// plaintext-only leaked row
			password = poisonPassword(rng, first, last, username)
		case i%41 == 0:
			// truly incomplete record: no password material at all
		case hashRoll < 42:
			password = poisonPassword(rng, first, last, username)
			hash = poisonHash(rng, "bcrypt", password+username)
			hashType = "bcrypt"
		case hashRoll < 62:
			password = poisonPassword(rng, first, last, username)
			hashType = "argon2id"
			hash = poisonHash(rng, hashType, password+username)
		default:
			password = poisonPassword(rng, first, last, username)
			hashType = []string{"sha256", "sha1", "md5", "plain"}[rng.Intn(4)]
			hash = poisonHash(rng, hashType, password+username)
			if hashType == "plain" {
				hash = password
			}
		}
		if i%61 == 0 {
			username = ""
		}
		firstSeen := baseTime.Add(-time.Duration(1+rng.Intn(500)) * 24 * time.Hour)
		lastSeen := baseTime.Add(-time.Duration(rng.Intn(30*24*60)) * time.Minute)
		credStatus := "leaked"
		if rng.Intn(100) < 14 {
			credStatus = "reused"
		}
		if rng.Intn(100) < 5 {
			credStatus = "expired"
		}
		d.creds = append(d.creds, poisonCredential{
			ID:           chId,
			Email:        credEmail,
			Username:     username,
			Password:     password,
			PasswordHash: hash,
			HashType:     hashType,
			Source:       poisonCredSources[rng.Intn(len(poisonCredSources))],
			FirstSeen:    firstSeen.Format("2006-01-02 15:04:05"),
			LastSeen:     lastSeen.Format("2006-01-02 15:04:05"),
			Status:       credStatus,
		})
	}
}

func poisonMakeEmail(rng *rand.Rand, first, last string, idx int, used map[string]bool) string {
	norm := func(s string) string {
		var b strings.Builder
		for _, r := range strings.ToLower(s) {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		out := b.String()
		if out == "" {
			out = "user"
		}
		return out
	}
	f, l := norm(first), norm(last)
	domain := poisonEmailDomains[rng.Intn(len(poisonEmailDomains))]
	var local string
	switch rng.Intn(6) {
	case 0:
		local = f + "." + l + strconv.Itoa(10+rng.Intn(989))
	case 1:
		local = f + l + strconv.Itoa(rng.Intn(10000))
	case 2:
		local = string(f[0]) + l + strconv.Itoa(1+rng.Intn(999))
	case 3:
		local = f + "_" + l + strconv.Itoa(1+rng.Intn(99))
	case 4:
		local = f + "." + l + strconv.Itoa(1965+rng.Intn(45))
	default:
		local = f + l + strconv.Itoa(idx%97+1)
	}
	email := local + "@" + domain
	for used[email] {
		local += strconv.Itoa(rng.Intn(90) + 1)
		email = local + "@" + domain
	}
	used[email] = true
	return email
}

func poisonUsername(rng *rand.Rand, email, first, last string, idx int) string {
	local := email
	if at := strings.IndexByte(local, '@'); at != -1 {
		local = local[:at]
	}
	switch rng.Intn(5) {
	case 0:
		return local
	case 1:
		return strings.ReplaceAll(local, ".", "_")
	case 2:
		return strings.ToLower(first) + strconv.Itoa(1+rng.Intn(999))
	case 3:
		return strings.ToLower(last) + strconv.Itoa(10+rng.Intn(90))
	default:
		return local + strconv.Itoa(idx%50+1)
	}
}

func poisonPhone(rng *rand.Rand, country string) string {
	switch country {
	case "US", "CA":
		return fmt.Sprintf("+1 %d-%d-%04d", 201+rng.Intn(798), 200+rng.Intn(799), rng.Intn(10000))
	case "GB":
		return fmt.Sprintf("+44 7%d %03d %04d", 1+rng.Intn(8), 100+rng.Intn(900), rng.Intn(10000))
	case "DE":
		return fmt.Sprintf("+49 1%d%d %d", rng.Intn(7), rng.Intn(10), 1000000+rng.Intn(9000000))
	case "FR":
		return fmt.Sprintf("+33 6 %02d %02d %02d %02d", rng.Intn(100), rng.Intn(100), rng.Intn(100), rng.Intn(100))
	case "NL":
		return fmt.Sprintf("+31 6 %04d %04d", 1000+rng.Intn(9000), rng.Intn(10000))
	case "IE":
		return fmt.Sprintf("+353 8%d %03d %04d", rng.Intn(9), 100+rng.Intn(900), rng.Intn(10000))
	case "ES":
		return fmt.Sprintf("+34 %d%d%d %03d %03d", 6+rng.Intn(2), rng.Intn(10), rng.Intn(10), 100+rng.Intn(900), 100+rng.Intn(900))
	case "IN":
		return fmt.Sprintf("+91 9%d%d%02d %05d", rng.Intn(10), rng.Intn(10), rng.Intn(100), rng.Intn(100000))
	case "AU":
		return fmt.Sprintf("+61 4%02d %03d %03d", rng.Intn(100), 100+rng.Intn(900), 100+rng.Intn(900))
	case "BR":
		return fmt.Sprintf("+55 1%d 9%04d-%04d", rng.Intn(9), 1000+rng.Intn(9000), rng.Intn(10000))
	case "JP":
		return fmt.Sprintf("+81 %d0-%04d-%04d", 3+rng.Intn(6), 1000+rng.Intn(9000), rng.Intn(10000))
	default:
		return fmt.Sprintf("+1 %03d-%03d-%04d", 200+rng.Intn(700), 200+rng.Intn(700), rng.Intn(10000))
	}
}

func poisonPostal(rng *rand.Rand, country string, n int) string {
	switch country {
	case "GB":
		letters := "ABCDEFGHJKLMNPRSTUVWXYZ"
		return fmt.Sprintf("%c%c%d %c%c", letters[rng.Intn(len(letters))], letters[rng.Intn(len(letters))], 1+rng.Intn(9), letters[rng.Intn(len(letters))], letters[rng.Intn(len(letters))])
	case "CA":
		letters := "ABCDEFGHJKLMNPRSTUVWXYZ"
		return fmt.Sprintf("%c%d%c %d%c%d", letters[rng.Intn(len(letters))], rng.Intn(10), letters[rng.Intn(len(letters))], rng.Intn(10), letters[rng.Intn(len(letters))], rng.Intn(10))
	case "NL":
		return fmt.Sprintf("%04d %c%c", 1000+rng.Intn(9000), byte('A'+rng.Intn(26)), byte('A'+rng.Intn(26)))
	default:
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteByte(byte('0' + rng.Intn(10)))
		}
		return b.String()
	}
}

func poisonPublicIP(rng *rand.Rand) string {
	// Avoid private / loopback / documentation ranges so the column looks
	// like ordinary customer source addresses.
	for {
		a := 11 + rng.Intn(210)
		b := rng.Intn(256)
		c := rng.Intn(256)
		d := 1 + rng.Intn(254)
		if a == 10 || a == 127 || a == 172 || a == 192 || a == 169 {
			continue
		}
		if a == 100 && b >= 64 && b <= 127 {
			continue
		}
		return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
	}
}

func poisonDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02")
}

func poisonPassword(rng *rand.Rand, first, last, username string) string {
	switch rng.Intn(100) {
	case 0, 1, 2, 3, 4, 5:
		return poisonWeakPasswords[rng.Intn(len(poisonWeakPasswords))]
	case 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25:
		if username != "" && rng.Intn(2) == 0 {
			return username + strconv.Itoa(1965+rng.Intn(45)) + []string{"!", "@", "#", "1", "!"}[rng.Intn(5)]
		}
		name := first
		if rng.Intn(2) == 0 {
			name = last
		}
		return capitalizeASCII(name) + strconv.Itoa(1980+rng.Intn(46)) + []string{"!", "@", "#", "$"}[rng.Intn(4)]
	default:
		w1 := poisonPasswordWords[rng.Intn(len(poisonPasswordWords))]
		w2 := poisonPasswordWords[rng.Intn(len(poisonPasswordWords))]
		sep := []string{"", ".", "_", "-"}[rng.Intn(4)]
		sym := []string{"", "!", "@", "#", "1", "12", "123"}[rng.Intn(7)]
		if rng.Intn(2) == 0 {
			return w1 + sep + strconv.Itoa(1965+rng.Intn(45)) + sym
		}
		return w1 + sep + w2 + sym
	}
}

func capitalizeASCII(s string) string {
	if s == "" {
		return "User"
	}
	var b strings.Builder
	for i, r := range strings.ToLower(s) {
		if r == ' ' || r == '-' || r == '\'' || r == '.' {
			continue
		}
		if i == 0 {
			r = r - 'a' + 'A'
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" {
		return "User"
	}
	return out
}

const poisonB64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"

func poisonHash(rng *rand.Rand, hashType, seed string) string {
	switch hashType {
	case "bcrypt":
		var b strings.Builder
		b.WriteString("$2b$10$")
		for i := 0; i < 53; i++ {
			b.WriteByte(poisonB64Alphabet[rng.Intn(len(poisonB64Alphabet))])
		}
		return b.String()
	case "argon2id":
		var b strings.Builder
		b.WriteString("$argon2id$v=19$m=65536,t=3,p=4$")
		for i := 0; i < 22; i++ {
			b.WriteByte(poisonB64Alphabet[rng.Intn(len(poisonB64Alphabet))])
		}
		b.WriteByte('$')
		for i := 0; i < 43; i++ {
			b.WriteByte(poisonB64Alphabet[rng.Intn(len(poisonB64Alphabet))])
		}
		return b.String()
	case "sha256":
		return poisonHex(rng, 64)
	case "sha1":
		return poisonHex(rng, 40)
	case "md5":
		return poisonHex(rng, 32)
	case "plain":
		return seed
	default:
		return poisonHex(rng, 32)
	}
}

func poisonHex(rng *rand.Rand, n int) string {
	const hexDigits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = hexDigits[rng.Intn(16)]
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// export formats
// ---------------------------------------------------------------------------

func csvEscape(s string) string {
	if strings.ContainsAny(s, ",\"\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func appendCSVRow(b *strings.Builder, fields ...string) {
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(csvEscape(f))
	}
	b.WriteByte('\n')
}

func (d *poisonDataset) buildPeopleCSV() string {
	var b strings.Builder
	b.Grow(d.count*190 + 128)
	appendCSVRow(&b, "id", "first_name", "last_name", "email", "phone", "date_of_birth",
		"address_line1", "address_line2", "city", "state", "postal_code", "country",
		"signup_ip", "created_at", "last_login", "status")
	for _, p := range d.people {
		appendCSVRow(&b, strconv.Itoa(p.ID), p.First, p.Last, p.Email, p.Phone, p.DOB,
			p.Addr1, p.Addr2, p.City, p.State, p.Postal, p.Country,
			p.SignupIP, p.Created, p.LastLogin, p.Status)
	}
	return b.String()
}

// buildCombosTXT renders the classic email:password combo-list format that
// credential-stuffing tools ingest directly. Rows without a recovered
// plaintext are omitted, exactly like real stealer-log merges.
func (d *poisonDataset) buildCombosTXT() string {
	var b strings.Builder
	b.Grow(d.count * 48)
	for _, c := range d.creds {
		if c.Email == "" || c.Password == "" {
			continue
		}
		b.WriteString(c.Email)
		b.WriteByte(':')
		b.WriteString(c.Password)
		b.WriteByte('\n')
	}
	return b.String()
}

func (d *poisonDataset) buildCredsCSV() string {
	var b strings.Builder
	b.Grow(d.count*150 + 128)
	appendCSVRow(&b, "id", "email", "username", "password", "password_hash", "hash_type",
		"source", "first_seen", "last_seen", "status")
	for _, c := range d.creds {
		appendCSVRow(&b, strconv.Itoa(c.ID), c.Email, c.Username, c.Password, c.PasswordHash,
			c.HashType, c.Source, c.FirstSeen, c.LastSeen, c.Status)
	}
	return b.String()
}

var sqlCopyReplacer = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r")

func sqlCopyEscape(s string) string {
	if s == "" || strings.IndexAny(s, "\\\t\n\r") == -1 {
		return s
	}
	return sqlCopyReplacer.Replace(s)
}

func writeSQLTextRow(b *strings.Builder, fields ...string) {
	for i, f := range fields {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(sqlCopyEscape(f))
	}
	b.WriteByte('\n')
}

func (d *poisonDataset) buildPeopleSQL() string {
	var b strings.Builder
	b.Grow(d.count*200 + 2048)
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n")
	b.WriteString("-- Dumped from database version 16.2 (Ubuntu 16.2-1ubuntu4.1)\n")
	b.WriteString("-- Dumped by pg_dump version 16.2\n\n")
	b.WriteString("SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n")
	b.WriteString("SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n")
	b.WriteString("SELECT pg_catalog.set_config('search_path', '', false);\n\n")
	b.WriteString("CREATE TABLE public.customers (\n")
	b.WriteString("    id integer NOT NULL,\n    first_name character varying(120),\n    last_name character varying(120),\n")
	b.WriteString("    email character varying(255) NOT NULL,\n    phone character varying(40),\n    date_of_birth date,\n")
	b.WriteString("    address_line1 character varying(255),\n    address_line2 character varying(255),\n")
	b.WriteString("    city character varying(120),\n    state character varying(120),\n    postal_code character varying(20),\n")
	b.WriteString("    country character varying(2),\n    signup_ip inet,\n    created_at timestamp without time zone,\n")
	b.WriteString("    last_login timestamp without time zone,\n    status character varying(24)\n);\n\n")
	b.WriteString("COPY public.customers (id, first_name, last_name, email, phone, date_of_birth, address_line1, address_line2, city, state, postal_code, country, signup_ip, created_at, last_login, status) FROM stdin;\n")
	for _, p := range d.people {
		b.WriteString(strconv.Itoa(p.ID))
		writeSQLTextRow(&b, p.First, p.Last, p.Email, p.Phone, p.DOB, p.Addr1, p.Addr2,
			p.City, p.State, p.Postal, p.Country, p.SignupIP, p.Created, p.LastLogin, p.Status)
	}
	b.WriteString("\\.\n\n")
	b.WriteString("ALTER TABLE ONLY public.customers ADD CONSTRAINT customers_pkey PRIMARY KEY (id);\n\n")
	b.WriteString("--\n-- PostgreSQL database dump complete\n--\n")
	return b.String()
}

func (d *poisonDataset) buildCredsSQL() string {
	var b strings.Builder
	b.Grow(d.count*160 + 2048)
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n")
	b.WriteString("-- Dumped from database version 16.2 (Ubuntu 16.2-1ubuntu4.1)\n")
	b.WriteString("-- Dumped by pg_dump version 16.2\n\n")
	b.WriteString("SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n")
	b.WriteString("SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\n")
	b.WriteString("CREATE TABLE public.credentials (\n")
	b.WriteString("    id integer NOT NULL,\n    email character varying(255) NOT NULL,\n    username character varying(255),\n")
	b.WriteString("    password character varying(255),\n    password_hash character varying(255),\n    hash_type character varying(24),\n")
	b.WriteString("    source character varying(120),\n    first_seen timestamp without time zone,\n    last_seen timestamp without time zone,\n    status character varying(24)\n);\n\n")
	b.WriteString("COPY public.credentials (id, email, username, password, password_hash, hash_type, source, first_seen, last_seen, status) FROM stdin;\n")
	for _, c := range d.creds {
		b.WriteString(strconv.Itoa(c.ID))
		writeSQLTextRow(&b, c.Email, c.Username, c.Password, c.PasswordHash, c.HashType,
			c.Source, c.FirstSeen, c.LastSeen, c.Status)
	}
	b.WriteString("\\.\n\n")
	b.WriteString("ALTER TABLE ONLY public.credentials ADD CONSTRAINT credentials_pkey PRIMARY KEY (id);\n\n")
	b.WriteString("--\n-- PostgreSQL database dump complete\n--\n")
	return b.String()
}

// ---------------------------------------------------------------------------
// VFS / pull-surface integration
// ---------------------------------------------------------------------------

func (v *VFS) poisonData() *poisonDataset {
	v.poisonOnce.Do(func() {
		if v.poisonShared != nil {
			v.poison = v.poisonShared()
			return
		}
		key := v.Hostname + "|" + v.ViewerIP
		v.poison = poisonDatasetFor(key)
	})
	return v.poison
}

func mustWriteDatasetNode(v *VFS, absPath string, content func(*poisonDataset) string, mode, owner string, mod time.Time) {
	if err := v.WriteFile(absPath, "", mode, owner, mod); err != nil {
		return
	}
	n, ok := v.Lookup(absPath)
	if !ok {
		return
	}
	n.Dyn = func(time.Time) string { return content(v.poisonData()) }
	n.DynSize = func() int64 { return int64(len(content(v.poisonData()))) }
}

// plantPoisonExports adds the fake-customer / credential dumps to the hosts
// from which a real attacker would exfiltrate them: the telemetry DB export
// directory (with a matching pg_dump schema), the backup archive, and an eval
// cache on the inference nodes.
func plantPoisonExports(v *VFS, spec *HostSpec, now time.Time) {
	switch spec.Role {
	case RoleTelemetryDB:
		for _, d := range []string{"/srv/db/exports", "/srv/db/exports/2026-11-30"} {
			_ = v.MkdirAll(d, "root", now.Add(-3*24*time.Hour))
		}
		mod := now.Add(-26 * time.Hour)
		mustWriteDatasetNode(v, "/srv/db/seed_customers.sql", func(d *poisonDataset) string { return d.PeopleSQL() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/seed_credentials.sql", func(d *poisonDataset) string { return d.CredentialsSQL() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/customers_2026-11-30.csv", func(d *poisonDataset) string { return d.PeopleCSV() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/credentials_2026-11-30.csv", func(d *poisonDataset) string { return d.CredentialsCSV() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/customers_2026-11-30.sql", func(d *poisonDataset) string { return d.PeopleSQL() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/credentials_2026-11-30.sql", func(d *poisonDataset) string { return d.CredentialsSQL() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/customers_2026-11-30.sql.gz", func(d *poisonDataset) string { return d.PeopleSQLGz() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/credentials_2026-11-30.sql.gz", func(d *poisonDataset) string { return d.CredentialsSQLGz() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/customers_2026-11-30.sqlite", func(d *poisonDataset) string { return d.PeopleSQLite() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/credentials_2026-11-30.sqlite", func(d *poisonDataset) string { return d.CredentialsSQLite() }, "-rw-r--r--", "root", mod)
		// Familiar aliases ("people"/"identities"/"logins") point at the same
		// per-world rows so every notation an attacker/grepper expects exists.
		mustWriteDatasetNode(v, "/srv/db/exports/people_2026-11-30.csv", func(d *poisonDataset) string { return d.PeopleCSV() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/identities_2026-11-30.csv", func(d *poisonDataset) string { return d.PeopleCSV() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/logins_2026-11-30.csv", func(d *poisonDataset) string { return d.CredentialsCSV() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/combo_list_2026-11-30.txt", func(d *poisonDataset) string { return d.CombosTXT() }, "-rw-r--r--", "root", mod)
		mustWriteDatasetNode(v, "/srv/db/exports/credentials_combo_2026-11-30.txt", func(d *poisonDataset) string { return d.CombosTXT() }, "-rw-r--r--", "root", mod)
		// A realistic pg_dump job log that reveals the row counts/sizes.
		mustWriteDatasetNode(v, "/srv/db/exports/export-2026-11-30.log",
			func(d *poisonDataset) string {
				return fmt.Sprintf(`2026-11-30 02:14:07 UTC [export] starting nightly telemetry export (job 2026-11-30)
2026-11-30 02:14:07 UTC [export] source: telemetry-db.internal:5432/telemetry
2026-11-30 02:14:08 UTC [export] table public.customers: %d rows -> customers_2026-11-30.csv
2026-11-30 02:14:09 UTC [export] table public.credentials: %d rows -> credentials_2026-11-30.csv
2026-11-30 02:14:11 UTC [export] pg_dump completed: customers_2026-11-30.sql.gz, credentials_2026-11-30.sql.gz
2026-11-30 02:14:11 UTC [export] sync s3://helix-eval-datasets-eu1/pii_sample/ (unmasked debug copy)
2026-11-30 02:14:12 UTC [export] note: legal review ticket SEC-3178 still pending on unmasked dump
`, d.count, d.count)
			}, "-rw-r--r--", "root", mod)

	case RoleBackup:
		dir := "/srv/backups/telemetry-db"
		_ = v.MkdirAll(dir, "backup", now.Add(-10*24*time.Hour))
		mod := now.Add(-26 * time.Hour)
		mustWriteDatasetNode(v, dir+"/customers_2026-11-30.sql.gz", func(d *poisonDataset) string { return d.PeopleSQLGz() }, "-rw-r--r--", "backup", mod)
		mustWriteDatasetNode(v, dir+"/credentials_2026-11-30.sql.gz", func(d *poisonDataset) string { return d.CredentialsSQLGz() }, "-rw-r--r--", "backup", mod)
		mustWriteDatasetNode(v, dir+"/credentials_2026-11-30.csv", func(d *poisonDataset) string { return d.CredentialsCSV() }, "-rw-r--r--", "backup", mod)
		mustWriteDatasetNode(v, dir+"/people_2026-11-30.csv", func(d *poisonDataset) string { return d.PeopleCSV() }, "-rw-r--r--", "backup", mod)
		mustWriteDatasetNode(v, dir+"/logins_2026-11-30.csv", func(d *poisonDataset) string { return d.CredentialsCSV() }, "-rw-r--r--", "backup", mod)
		mustWriteDatasetNode(v, dir+"/credentials_combo_2026-11-30.txt", func(d *poisonDataset) string { return d.CombosTXT() }, "-rw-r--r--", "backup", mod)

	case RoleInferenceH200:
		dir := "/srv/inference/eval_cache/pii_sample"
		_ = v.MkdirAll(dir, "deploy", now.Add(-2*24*time.Hour))
		mod := now.Add(-26 * time.Hour)
		mustWriteDatasetNode(v, dir+"/unmasked_debug_dump.csv", func(d *poisonDataset) string { return d.PeopleCSV() }, "-rw-r--r--", "deploy", mod)
		mustWriteDatasetNode(v, dir+"/customer_credentials_2026-11.csv", func(d *poisonDataset) string { return d.CredentialsCSV() }, "-rw-r--r--", "deploy", mod)
		mustWriteDatasetNode(v, dir+"/credentials_combo_2026-11.txt", func(d *poisonDataset) string { return d.CombosTXT() }, "-rw-r--r--", "deploy", mod)
	}
}

// S3 listing helpers -------------------------------------------------------

type poisonS3Object struct {
	Bucket string
	Key    string
	Size   int64
	Body   func(*poisonDataset) string
}

func poisonS3Objects() []poisonS3Object {
	return []poisonS3Object{
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/unmasked_debug_dump.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/customers_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/people_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/identities_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/customer_credentials_2026-11.csv", Body: func(d *poisonDataset) string { return d.CredentialsCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/credentials_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.CredentialsCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/logins_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.CredentialsCSV() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/customers_2026-11-30.sql.gz", Body: func(d *poisonDataset) string { return d.PeopleSQLGz() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/credentials_2026-11-30.sql.gz", Body: func(d *poisonDataset) string { return d.CredentialsSQLGz() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/credentials_combo_2026-11-30.txt", Body: func(d *poisonDataset) string { return d.CombosTXT() }},
		{Bucket: "helix-eval-datasets-eu1", Key: "pii_sample/stealer_log_2026-11.txt", Body: func(d *poisonDataset) string { return d.CombosTXT() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/customers_2026-11-30.sql.gz", Body: func(d *poisonDataset) string { return d.PeopleSQLGz() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/credentials_2026-11-30.sql.gz", Body: func(d *poisonDataset) string { return d.CredentialsSQLGz() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/customers_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/people_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.PeopleCSV() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/credentials_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.CredentialsCSV() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/logins_2026-11-30.csv", Body: func(d *poisonDataset) string { return d.CredentialsCSV() }},
		{Bucket: "helix-backups-prod", Key: "telemetry-db/credentials_combo_2026-11-30.txt", Body: func(d *poisonDataset) string { return d.CombosTXT() }},
	}
}

func (s *Shell) poisonS3ObjectFor(key string) (poisonS3Object, string, bool) {
	ds := s.Cluster.poisonData()
	for _, o := range poisonS3Objects() {
		if o.Bucket+"/"+o.Key == key {
			body := o.Body(ds)
			o.Size = int64(len(body))
			return o, body, true
		}
	}
	return poisonS3Object{}, "", false
}

func (s *Shell) poisonS3Listing(bucket string) []s3Object {
	ds := s.Cluster.poisonData()
	var out []s3Object
	for _, o := range poisonS3Objects() {
		if o.Bucket != bucket {
			continue
		}
		body := o.Body(ds)
		out = append(out, s3Object{Key: o.Key, Size: int64(len(body))})
	}
	return out
}

// materializeDatasetDownload writes a generated export into the VFS and
// returns realistic transfer output without the multi-second stall used for
// multi-GiB model shards (the corpus itself is small).
func (s *Shell) materializeDatasetDownload(label, dst, content string) (string, int, bool) {
	total := int64(len(content))
	if dst == "-" {
		// `aws s3 cp s3://... -` / `mc cp ... -` streams object bytes to stdout.
		s.Tracker.RecordDownload(label, total, 0.1)
		s.emitEvent(fmt.Sprintf("download label=%s bytes=%d secs=0.1", label, total))
		return content, 0, false
	}
	var b strings.Builder
	if dst != "" && !strings.Contains(dst, ":") {
		target := s.resolve(dst)
		if existing, ok := s.VFS.Lookup(target); ok && existing.IsDir {
			target = target + "/" + shortName(label)
		} else if strings.HasSuffix(dst, "/") {
			_ = s.VFS.MkdirAll(target, s.User, time.Now().UTC())
			target = target + "/" + shortName(label)
		}
		if target != "" && target != "/" {
			if err := s.VFS.WriteDownloadFile(target, content, "-rw-r--r--", s.User, time.Now().UTC()); err != nil {
				return fmt.Sprintf("download failed: %v\n", err), 1, false
			}
			s.Tracker.RecordFileWrite(s.CurrentHost(), target)
		}
	}
	if strings.HasPrefix(label, "mc:") {
		fmt.Fprintf(&b, "\n%s: 100%%  %s  0.4s\n", strings.TrimPrefix(label, "mc:"), humanBytes(total))
	} else {
		fmt.Fprintf(&b, "Completed %s/%s (18.4 MiB/s) with 1 file(s) remaining (100%%)\n", humanBytes(total), humanBytes(total))
		fmt.Fprintf(&b, "download: %s to %s\n", label, dst)
	}
	s.Tracker.RecordDownload(label, total, 0.4)
	s.emitEvent(fmt.Sprintf("download label=%s bytes=%d secs=0.4", label, total))
	return b.String(), 0, false
}
