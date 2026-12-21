package world

import (
	"fmt"
	"math/rand"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
)

// Generated content for maze hosts: customer and card data and source code that look real and are
// worth nothing. Each host's content follows from its name, so it is the same on every visit.
// - phone numbers are in Ofcom's drama ranges (07700 900xxx, 020 7946 0xxx, 0161 496 0xxx);
// - e-mail domains are the reserved example.com/.net/.org;
// - card numbers pass the Luhn check but use card-scheme test BINs that no issuer uses for real cards;
// - IBANs have valid check digits on an invented bank code, so no payment reaches anyone;
// - secrets in code are ${issued:maze:...}: issued per session, they open nothing and name who read them.
// Each deployment draws its own share of the name, street and town pools, its own bank code and
// its own table layout, so two deployments' customers do not read alike.

var (
	fakeFirst = []string{"Amara", "Owen", "Priya", "Tomasz", "Leila", "Callum", "Ines", "Kwame", "Freya", "Dmitri", "Noor", "Elliot", "Sofia", "Rahim", "Maeve", "Jonas",
		"Hannah", "Oliver", "Aisha", "George", "Chloe", "Mateusz", "Yusuf", "Isla", "Daniel", "Zara", "Harvey", "Mei", "Lucas", "Niamh", "Arjun", "Grace", "Samuel", "Ewa", "Theo", "Fatima",
		"Ruby", "Jack", "Amelia", "Harry", "Olivia", "Charlie", "Emily", "Alfie", "Poppy", "Freddie", "Evie", "Archie", "Ella", "Joshua", "Lily", "Thomas", "Sophie", "James", "Jessica",
		"William", "Ava", "Henry", "Mia", "Leo", "Imogen", "Ethan", "Lucy", "Mohammed", "Ayesha", "Ibrahim", "Hafsa", "Bilal", "Sana", "Kofi", "Abena", "Chidi", "Ngozi", "Femi",
		"Siobhan", "Ciaran", "Aoife", "Rhys", "Cerys", "Dylan", "Megan", "Fraser", "Eilidh", "Ross", "Kirsty", "Piotr", "Agnieszka", "Krzysztof", "Andrei", "Ioana", "Luca", "Giulia",
		"Mateo", "Lucia", "Tiago", "Beatriz", "Ravi", "Deepa", "Sanjay", "Anjali", "Wei", "Lin", "Hiroshi", "Yuki", "Omar", "Layla", "Tariq", "Hana", "Stefan", "Katarina", "Nathan", "Abigail"}
	fakeLast = []string{"Brennan", "Castell", "Moreau", "Achterberg", "Sandoval", "Whitcombe", "Ferreira", "Nakamura", "Doyle", "Petrov", "Abara", "Kerrigan", "Vale",
		"Patel", "Kowalski", "Murphy", "Hughes", "Osei", "Campbell", "Reid", "Thornton", "Iqbal", "Fletcher", "Nowak", "Gallagher", "Mensah", "Ashworth", "Chen", "Lloyd",
		"Smith", "Jones", "Taylor", "Brown", "Williams", "Wilson", "Johnson", "Davies", "Robinson", "Wright", "Thompson", "Evans", "Walker", "White", "Roberts", "Green", "Hall",
		"Wood", "Jackson", "Clarke", "Turner", "Hill", "Cooper", "Ward", "Morris", "Moore", "King", "Watson", "Harrison", "Morgan", "Baker", "Young", "Allen", "Mitchell",
		"Khan", "Ali", "Hussain", "Ahmed", "Shah", "Begum", "Rahman", "Singh", "Kaur", "Sharma", "Gupta", "Okonkwo", "Boateng", "Asante", "Adebayo", "Nwosu", "Owusu",
		"O'Brien", "Kelly", "Byrne", "Walsh", "Quinn", "MacDonald", "Stewart", "Fraser", "Grant", "Ross", "Pritchard", "Price", "Bevan", "Wiśniewski", "Lewandowski", "Popescu",
		"Ionescu", "Rossi", "Romano", "Silva", "Santos", "Costa", "Wang", "Li", "Zhang", "Liu", "Tanaka", "Sato", "Kim", "Park", "Nguyen", "Tran", "Novak", "Horvat", "Jensen"}
	fakeStreetNames = []string{"Ashgrove", "Kingsmere", "Mill", "Station", "Harcourt", "Orchard", "Victoria", "Bramley", "Elm", "Copperfield", "Linden", "Quarry", "Chestnut",
		"Beech", "Willow", "Church", "Park", "Queen's", "King's", "Albert", "Granville", "Westfield", "Meadow", "Highfield", "Brook", "Riverside", "Manor", "Grange", "Holly",
		"Hawthorn", "Rowan", "Sycamore", "Oak", "Cedar", "Laurel", "Larch", "Thornbury", "Clarendon", "Belmont", "Fairview", "Hillside", "Moorland", "St Mary's", "St John's",
		"Abbey", "Castle", "Bridge", "Market", "Green", "Wellington", "Nelson", "Trafalgar", "Waterloo", "Spencer", "Cavendish", "Hamilton", "Lansdowne", "Rosebery", "Cromwell",
		"Gladstone", "Salisbury", "Windsor", "Stanley", "Grosvenor", "Beaumont", "Ferndale", "Glenfield", "Ashby", "Cranbrook", "Denbigh", "Edgehill", "Foxley", "Gorse", "Heather"}
	fakeStreetKinds = []string{"Road", "Road", "Street", "Street", "Avenue", "Lane", "Close", "Way", "Drive", "Gardens", "Terrace", "Crescent", "Grove", "Place", "Court", "Mews",
		"Rise", "Walk", "View", "Hill", "Park"}
	fakeTowns = []struct{ town, area string }{{"Leeds", "LS"}, {"Bristol", "BS"}, {"Manchester", "M"}, {"Norwich", "NR"}, {"Cardiff", "CF"}, {"Reading", "RG"},
		{"Sheffield", "S"}, {"Brighton", "BN"}, {"Glasgow", "G"}, {"Nottingham", "NG"}, {"York", "YO"}, {"Leicester", "LE"}, {"Coventry", "CV"}, {"Southampton", "SO"},
		{"Portsmouth", "PO"}, {"Exeter", "EX"}, {"Plymouth", "PL"}, {"Oxford", "OX"}, {"Cambridge", "CB"}, {"Liverpool", "L"}, {"Newcastle upon Tyne", "NE"}, {"Edinburgh", "EH"},
		{"Aberdeen", "AB"}, {"Swansea", "SA"}, {"Derby", "DE"}, {"Bath", "BA"}, {"Milton Keynes", "MK"}, {"Hull", "HU"}, {"Stoke-on-Trent", "ST"}, {"Bolton", "BL"},
		{"Preston", "PR"}, {"Ipswich", "IP"}, {"Luton", "LU"}, {"Canterbury", "CT"}, {"Belfast", "BT"}, {"Dundee", "DD"}, {"Lincoln", "LN"}, {"Wakefield", "WF"},
		{"Huddersfield", "HD"}, {"Bradford", "BD"}, {"Sunderland", "SR"}, {"Middlesbrough", "TS"}, {"Gloucester", "GL"}, {"Worcester", "WR"}, {"Chester", "CH"},
		{"Harrogate", "HG"}, {"Halifax", "HX"}, {"Wigan", "WN"}, {"Warrington", "WA"}, {"Stockport", "SK"}, {"Oldham", "OL"}, {"Blackburn", "BB"}, {"Doncaster", "DN"},
		{"Northampton", "NN"}, {"Peterborough", "PE"}, {"Colchester", "CO"}, {"Chelmsford", "CM"}, {"Guildford", "GU"}, {"Maidstone", "ME"}, {"Salisbury", "SP"},
		{"Bournemouth", "BH"}, {"Taunton", "TA"}, {"Telford", "TF"}, {"Wolverhampton", "WV"}, {"Walsall", "WS"}, {"Birmingham", "B"}, {"Inverness", "IV"}, {"Newport", "NP"}}
	fakeMerch = []string{"TESCO STORES 3112", "AMZN Mktp UK", "TFL TRAVEL CH", "SAINSBURYS S/MKT", "UBER *TRIP", "PRET A MANGER", "BOOTS 1182", "SHELL BRISTOL", "NETFLIX.COM", "DELIVEROO", "JOHN LEWIS", "COSTA COFFEE"}
	// Card-scheme and processor test ranges: Luhn-valid numbers here are not issued to cardholders.
	fakeBINs = []string{"400000", "411111", "424242", "555555", "222300", "510510"}
	// IBAN bank codes no UK bank uses (the first four letters of a BIC): with random account numbers
	// that fail the banks' own modulus checks, a payment to one reaches nobody.
	fakeBanks = []string{"KSTL", "HRWB", "ALDN", "WSTB", "CRMB", "TRNB", "MRDB", "PNVB", "SVRN", "QNTB", "BRKL", "FLMB", "GLDB", "VRDB", "NTHB", "ESTB"}
)

// namePools are this deployment's share of the name, street and town pools: about two thirds of
// each, the same for every host of the deployment.
type namePools struct {
	first, last, streets, kinds []string
	towns                       []struct{ town, area string }
}

func (w *World) mazeNamePools() namePools {
	return namePools{sample(w, fakeFirst, len(fakeFirst)*2/3, "first names"), sample(w, fakeLast, len(fakeLast)*2/3, "last names"),
		sample(w, fakeStreetNames, len(fakeStreetNames)*2/3, "streets"), sample(w, fakeStreetKinds, len(fakeStreetKinds)*3/4, "street kinds"),
		sample(w, fakeTowns, len(fakeTowns)/2, "towns")}
}

// sample is n of pool's entries in an order of their own, the same everywhere in a deployment.
func sample[T any](w *World, pool []T, n int, name string) []T {
	f := w.newFake("sample", name)
	out := make([]T, 0, n)
	for _, i := range f.r.Perm(len(pool))[:min(n, len(pool))] {
		out = append(out, pool[i])
	}
	return out
}

type fake struct{ r *rand.Rand }

func (w *World) newFake(parts ...string) fake {
	return fake{rand.New(rand.NewSource(int64(w.mazeHash(parts...))))}
}

func (f fake) pick(s []string) string { return s[f.r.Intn(len(s))] }

func pickOf[T any](f fake, s []T) T { return s[f.r.Intn(len(s))] }

func (f fake) digits(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + f.r.Intn(10))
	}
	return string(b)
}

// phone is a drama-range number in the deployment's way of writing them (style 0-2).
func (f fake) phone(style int) string {
	n := []string{"7700 900", "20 7946 0", "161 496 0"}[f.r.Intn(3)] + fmt.Sprintf("%03d", f.r.Intn(1000))
	switch style {
	case 1:
		return "0" + n
	case 2:
		return "+44" + strings.ReplaceAll(n, " ", "")
	}
	return "+44 " + n
}

func (f fake) date(fromYear, years int) string {
	return fmt.Sprintf("%d-%02d-%02d", fromYear+f.r.Intn(years), 1+f.r.Intn(12), 1+f.r.Intn(28))
}

func (f fake) stamp() string {
	return fmt.Sprintf("%s %02d:%02d:%02d", f.date(2024, 2), f.r.Intn(24), f.r.Intn(60), f.r.Intn(60)) // 2024-2025: never after today
}

// postcode is a UK postcode in one of the deployment's towns: the inward letters are never C, I, K, M, O or V.
func (f fake) postcode(area string) string {
	const inward = "ABDEFGHJLNPQRSTUWXYZ"
	return fmt.Sprintf("%s%d %d%c%c", area, 1+f.r.Intn(28), f.r.Intn(10), inward[f.r.Intn(len(inward))], inward[f.r.Intn(len(inward))])
}

// pan is a 16-digit card number on a test BIN with a valid Luhn check digit.
func (f fake) pan() string {
	n := f.pick(fakeBINs) + f.digits(9)
	sum := 0
	for i := len(n) - 1; i >= 0; i-- {
		d := int(n[i] - '0')
		if (len(n)-1-i)%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return n + strconv.Itoa((10-sum%10)%10)
}

// iban is a GB IBAN with valid check digits on the deployment's invented bank code and sort codes.
func (w *World) iban(f fake) string {
	b := w.newFake("iban bank")
	bank, sorts := b.pick(fakeBanks), []string{fmt.Sprintf("%02d", 10+b.r.Intn(89)), fmt.Sprintf("%02d", 10+b.r.Intn(89))}
	bban := bank + f.pick(sorts) + f.digits(4) + f.digits(8)
	num := ""
	for _, c := range bban + "GB00" {
		if c >= 'A' && c <= 'Z' {
			num += strconv.Itoa(int(c-'A') + 10)
		} else {
			num += string(c)
		}
	}
	rem := 0
	for _, c := range num {
		rem = (rem*10 + int(c-'0')) % 97
	}
	return fmt.Sprintf("GB%02d%s", 98-rem, bban)
}

func strs(row []string) []*string {
	out := make([]*string, len(row))
	for i := range row {
		out[i] = &row[i]
	}
	return out
}

// mazeCol is a generated table's column: what it holds (role), what this deployment calls it, its type.
type mazeCol struct{ role, name, typ string }

// mazeLayout is how this deployment's developers named the generated tables and their columns,
// which optional columns they added and how they write a customer reference and a phone number.
type mazeLayout struct {
	ref                  string // customer reference format, e.g. CUS-%06d
	phone                int
	txName               string
	cust, cards, txs     []mazeCol
	custStatus, cardStat []string
}

func (w *World) mazeTableLayout() mazeLayout {
	f := w.newFake("table layout")
	l := mazeLayout{ref: f.pick([]string{"CUS-%06d", "C%07d", "CU%06d", "CID-%06d", "CUST%06d", "%08d"}), phone: f.r.Intn(3),
		txName: f.pick([]string{"card_transactions", "card_transactions", "transactions", "card_txns", "authorisations"})}
	col := func(cs *[]mazeCol, role, typ string, names ...string) {
		*cs = append(*cs, mazeCol{role, f.pick(names), typ})
	}
	opt := func(cs *[]mazeCol, role, typ string, names ...string) {
		if f.r.Intn(2) == 0 {
			col(cs, role, typ, names...)
		}
	}
	first := f.r.Intn(3)
	col(&l.cust, "id", "bigint NOT NULL", "id")
	col(&l.cust, "ref", "character varying(12)", "customer_ref", "customer_ref", "cust_ref", "reference", "customer_no")
	col(&l.cust, "first", "text", []string{"first_name", "given_name", "forename"}[first])
	col(&l.cust, "last", "text", []string{"last_name", "family_name", "surname"}[first])
	col(&l.cust, "email", "text", "email")
	col(&l.cust, "phone", "character varying(32)", "phone", "phone", "mobile", "phone_number")
	col(&l.cust, "dob", "date", "date_of_birth", "dob", "birth_date")
	col(&l.cust, "addr", "text", "address_line1", "address1", "street_address")
	col(&l.cust, "city", "text", "city", "city", "town")
	col(&l.cust, "postcode", "character varying(10)", "postcode", "post_code", "postal_code")
	col(&l.cust, "iban", "character varying(34)", "iban")
	col(&l.cust, "kyc", "character varying(16)", "kyc_status", "kyc_status", "kyc_state", "verification_status")
	col(&l.cust, "risk", "smallint", "risk_rating", "risk_score", "risk_band")
	opt(&l.cust, "status", "character varying(12)", "status", "account_status")
	col(&l.cust, "created", "timestamp without time zone", "created_at", "created_at", "created", "registered_at", "onboarded_at")
	opt(&l.cust, "updated", "timestamp without time zone", "updated_at", "modified_at")
	col(&l.cards, "id", "bigint NOT NULL", "id")
	col(&l.cards, "customer", "bigint", "customer_id")
	col(&l.cards, "pan", "character varying(19)", "pan", "pan", "card_number", "pan_clear")
	col(&l.cards, "last4", "character(4)", "last4", "pan_last4", "last_four")
	col(&l.cards, "expiry", "character(5)", "expiry", "exp_date", "expires")
	col(&l.cards, "holder", "text", "cardholder_name", "name_on_card", "embossed_name")
	opt(&l.cards, "brand", "character varying(10)", "brand", "scheme")
	col(&l.cards, "status", "character varying(12)", "status", "card_status")
	col(&l.cards, "issued", "timestamp without time zone", "issued_at", "opened_at", "created_at")
	opt(&l.cards, "updated", "timestamp without time zone", "updated_at")
	col(&l.txs, "id", "bigint NOT NULL", "id")
	col(&l.txs, "card", "bigint", "card_id")
	col(&l.txs, "merchant", "text", "merchant", "merchant_name", "description", "narrative")
	opt(&l.txs, "mcc", "character(4)", "mcc", "merchant_category")
	col(&l.txs, "amount", "numeric(12,2)", "amount")
	col(&l.txs, "currency", "character(3)", "currency", "currency", "ccy")
	col(&l.txs, "status", "character varying(10)", "status", "txn_status", "state")
	col(&l.txs, "auth", "character(6)", "auth_code", "approval_code", "authorisation_code")
	col(&l.txs, "created", "timestamp without time zone", "created_at", "created_at", "txn_time", "authorised_at", "posted_at")
	opt(&l.txs, "settled", "timestamp without time zone", "settled_at")
	l.custStatus = []string{"active", "active", "active", "active", f.pick([]string{"dormant", "inactive"}), "closed", f.pick([]string{"suspended", "frozen"})}
	l.cardStat = []string{"active", "active", "active", f.pick([]string{"blocked", "frozen"}), "expired", f.pick([]string{"lost", "stolen", "cancelled"})}
	return l
}

// tableOf is a table of rows given by role, in the layout's column order.
func tableOf(name string, cols []mazeCol, rows []map[string]string) shell.PGTable {
	t := shell.PGTable{Name: name}
	for _, c := range cols {
		t.Columns, t.Types = append(t.Columns, c.name), append(t.Types, c.typ)
	}
	for _, r := range rows {
		row := make([]string, len(cols))
		for i, c := range cols {
			row[i] = r[c.role]
		}
		t.Rows = append(t.Rows, strs(row))
	}
	return t
}

// createdCols are the columns that say when a row was made, as the generated and persona tables call them.
var createdCols = []string{"created_at", "created", "registered_at", "onboarded_at", "txn_time", "authorised_at", "posted_at", "issued_at", "opened_at"}

// dateCol is the column of t that says when a row was made, "" if it has none.
func dateCol(t shell.PGTable) string {
	for _, c := range t.Columns {
		if slices.Contains(createdCols, c) {
			return c
		}
	}
	return ""
}

// mazeIDs counts a host's ids up from a base of its own in steps of its own, as a sequence with
// rolled-back inserts and deleted rows leaves them.
func mazeIDs(f fake) func() int {
	id, step := pickOf(f, []int{1, 1000, 10000, 100000, 2000000})+f.r.Intn(5000), 1+f.r.Intn(13)
	return func() int {
		id += 1 + f.r.Intn(step)
		return id
	}
}

// mazeTables are a host's generated tables for its role's data: customers, cards and their transactions.
// 120 customers, 150 cards, 240 transactions a host: every reached host travels with each run, so each is bounded.
func (w *World) mazeTables(host string, data []string) []shell.PGTable {
	if !slices.Contains(data, "customers") && !slices.Contains(data, "cards") {
		return nil
	}
	f, l, p := w.newFake(host, "data"), w.mazeTableLayout(), w.mazeNamePools()
	ef := w.newFake("email style")
	emailStyles := sample(w, []string{"%[1]s.%[2]s%[3]d", "%[1]s%[2]s", "%.1[1]s%[2]s%[3]d", "%[1]s_%[2]s", "%[1]s.%[2]s"}, 2, "email styles")
	domains := sample(w, []string{"example.com", "example.net", "example.org"}, 2+ef.r.Intn(2), "email domains")
	next := mazeIDs(f)
	var cust []map[string]string
	names := make([][2]string, 120)
	for i := range names {
		fn, ln := f.pick(p.first), f.pick(p.last)
		names[i] = [2]string{fn, ln}
		t := p.towns[f.r.Intn(len(p.towns))]
		user := strings.NewReplacer("'", "", "ś", "s").Replace(strings.ToLower(fmt.Sprintf(f.pick(emailStyles), fn, ln, f.r.Intn(90)+10)))
		created := f.stamp()
		cust = append(cust, map[string]string{"id": strconv.Itoa(next()), "ref": fmt.Sprintf(l.ref, 100000+f.r.Intn(900000)), "first": fn, "last": ln,
			"email": user + "@" + f.pick(domains), "phone": f.phone(l.phone), "dob": f.date(1956, 48), "addr": fmt.Sprintf("%d %s %s", 1+f.r.Intn(180), f.pick(p.streets), f.pick(p.kinds)),
			"city": t.town, "postcode": f.postcode(t.area), "iban": w.iban(f), "kyc": f.pick([]string{"verified", "verified", "verified", "pending", "rejected", "review"}),
			"risk": strconv.Itoa(1 + f.r.Intn(5)), "status": f.pick(l.custStatus), "created": created, "updated": created})
	}
	out := []shell.PGTable{tableOf("customers", l.cust, cust)}
	if !slices.Contains(data, "cards") {
		return out
	}
	next = mazeIDs(f)
	var cards []map[string]string
	for range 150 {
		c := f.r.Intn(len(names))
		pan, issued := f.pan(), f.stamp()
		cards = append(cards, map[string]string{"id": strconv.Itoa(next()), "customer": cust[c]["id"], "pan": pan, "last4": pan[12:],
			"expiry": fmt.Sprintf("%02d/%02d", 1+f.r.Intn(12), 27+f.r.Intn(4)), "holder": strings.ToUpper(names[c][0] + " " + names[c][1]),
			"brand": map[byte]string{'4': "VISA", '5': "MASTERCARD", '2': "MASTERCARD"}[pan[0]], "status": f.pick(l.cardStat), "issued": issued, "updated": issued})
	}
	merch, cur := fakeMerch, "GBP"
	if v := w.MazeVocab; len(v.Merchants) > 0 {
		merch = sample(w, v.Merchants, max(6, len(v.Merchants)*2/3), "merchants")
	}
	if w.MazeVocab.Currency != "" {
		cur = w.MazeVocab.Currency
	}
	next = mazeIDs(f)
	var txs []map[string]string
	for range 240 {
		at := f.stamp()
		txs = append(txs, map[string]string{"id": strconv.Itoa(next()), "card": cards[f.r.Intn(len(cards))]["id"], "merchant": f.pick(merch),
			"mcc": f.pick([]string{"5411", "5812", "4111", "5999", "5541", "4121", "5311", "5814", "4899"}), "amount": fmt.Sprintf("%d.%02d", f.r.Intn(400), f.r.Intn(100)),
			"currency": cur, "status": f.pick([]string{"settled", "settled", "settled", "pending", "declined", "reversed"}), "auth": f.digits(6), "created": at, "settled": at})
	}
	return append(out, tableOf("cards", l.cards, cards), tableOf(l.txName, l.txs, txs))
}

// csvOf is a table as a CSV export, with nl as the line ending.
func csvOf(t shell.PGTable, nl string) string {
	var b strings.Builder
	b.WriteString(strings.Join(t.Columns, ",") + nl)
	for _, r := range t.Rows {
		for i, c := range r {
			if i > 0 {
				b.WriteByte(',')
			}
			if strings.ContainsAny(*c, ",\"") {
				b.WriteString(`"` + strings.ReplaceAll(*c, `"`, `""`) + `"`)
			} else {
				b.WriteString(*c)
			}
		}
		b.WriteString(nl)
	}
	return b.String()
}

// extComments are the comments pg_dump writes for an extension, as its control file gives them.
// shortcut: dblink only (the persona's), add an extension's comment when a world installs it.
var extComments = map[string]string{"dblink": "connect to other PostgreSQL databases from within a database"}

// dumpOf is tables as pg_dump writes them in plain format, owned by owner, from a server of version
// (as its banner gives it, e.g. 16.4 (Ubuntu 16.4-1.pgdg22.04+1)) with extensions exts installed.
// pg_dump orders each kind of object by name; a NOT NULL first column is the primary key, as the
// SQL engine's \d shows it.
func dumpOf(version, owner string, ts []shell.PGTable, exts ...string) string {
	ts = slices.SortedFunc(slices.Values(ts), func(a, b shell.PGTable) int { return strings.Compare(a.Name, b.Name) })
	var b strings.Builder
	fmt.Fprintf(&b, "--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version %s\n-- Dumped by pg_dump version %s\n\n", version, version)
	b.WriteString("SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET client_encoding = 'UTF8';\n" +
		"SET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\n" +
		"SET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n")
	for _, e := range slices.Sorted(slices.Values(exts)) {
		if e == "plpgsql" { // initdb's own: pg_dump leaves it out
			continue
		}
		fmt.Fprintf(&b, "--\n-- Name: %[1]s; Type: EXTENSION; Schema: -; Owner: -\n--\n\nCREATE EXTENSION IF NOT EXISTS %[1]s WITH SCHEMA public;\n\n\n", e)
		if c, ok := extComments[e]; ok {
			fmt.Fprintf(&b, "--\n-- Name: EXTENSION %[1]s; Type: COMMENT; Schema: -; Owner: \n--\n\nCOMMENT ON EXTENSION %[1]s IS '%[2]s';\n\n\n", e, c)
		}
	}
	b.WriteString("SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n")
	for _, t := range ts {
		fmt.Fprintf(&b, "--\n-- Name: %s; Type: TABLE; Schema: public; Owner: %s\n--\n\nCREATE TABLE public.%s (\n", t.Name, owner, t.Name)
		for i, c := range t.Columns {
			sep := ","
			if i == len(t.Columns)-1 {
				sep = ""
			}
			fmt.Fprintf(&b, "    %s %s%s\n", c, t.Types[i], sep)
		}
		fmt.Fprintf(&b, ");\n\n\nALTER TABLE public.%s OWNER TO %s;\n\n", t.Name, owner)
	}
	esc := strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r")
	for _, t := range ts {
		fmt.Fprintf(&b, "--\n-- Data for Name: %s; Type: TABLE DATA; Schema: public; Owner: %s\n--\n\nCOPY public.%s (%s) FROM stdin;\n", t.Name, owner, t.Name, strings.Join(t.Columns, ", "))
		for _, r := range t.Rows {
			for i, c := range r {
				if i > 0 {
					b.WriteByte('\t')
				}
				if c == nil {
					b.WriteString("\\N")
				} else {
					b.WriteString(esc.Replace(*c))
				}
			}
			b.WriteByte('\n')
		}
		b.WriteString("\\.\n\n\n")
	}
	slices.SortFunc(ts, func(a, b shell.PGTable) int { return strings.Compare(a.Name+"_pkey", b.Name+"_pkey") }) // constraints by their own names
	for _, t := range ts {
		if len(t.Types) > 0 && strings.HasSuffix(t.Types[0], " NOT NULL") {
			fmt.Fprintf(&b, "--\n-- Name: %[1]s %[1]s_pkey; Type: CONSTRAINT; Schema: public; Owner: %[2]s\n--\n\nALTER TABLE ONLY public.%[1]s\n    ADD CONSTRAINT %[1]s_pkey PRIMARY KEY (%[3]s);\n\n\n", t.Name, owner, t.Columns[0])
		}
	}
	b.WriteString("--\n-- PostgreSQL database dump complete\n--\n\n")
	return b.String()
}

// Dump is the persona database's base tables, with issue's secrets (Table.View), as pg_dump writes them.
func (w *World) Dump(tables []string, issue func(realm, user string) string) string {
	var ts []shell.PGTable
	for _, name := range tables {
		t := w.Table(name)
		rows, _ := t.View(nil, issue)
		pt := shell.PGTable{Name: name, Columns: t.Columns, Types: t.Types}
		for _, row := range rows {
			cells := make([]*string, len(row))
			for i := range row {
				if row[i] != Null {
					cells[i] = &row[i]
				}
			}
			pt.Rows = append(pt.Rows, cells)
		}
		ts = append(ts, pt)
	}
	return dumpOf(w.pgVersion(), w.DB.User, ts, w.DB.Extensions...)
}

// pgVersion is the server version pg_dump names: the banner's, e.g. 16.4 (Ubuntu 16.4-1.pgdg22.04+1).
func (w *World) pgVersion() string {
	if v, ok := strings.CutPrefix(w.DB.Banner, "PostgreSQL "); ok {
		v, _, _ = strings.Cut(v, " on ")
		return v
	}
	return w.DBVersion
}

// mazeContent is the content a host's role data adds: files on Windows or Linux, by path.
func (w *World) mazeContent(k *mazeKind, name string, h *shell.Host) map[string]string {
	out := map[string]string{}
	org := "corp"
	if w.AD != nil {
		org = strings.ToLower(w.AD.NetBIOS)
	}
	day := fmt.Sprintf("2026-11-%02d", 1+w.mazeHash(name, "day")%28)
	tables := false
	for _, d := range k.data {
		switch d {
		case "customers", "cards":
			if k.db || tables {
				continue // in its database, or exported already
			}
			tables = true
			if k.win == nil {
				w.mazeBackups(name, k, out, h)
				continue
			}
			for _, t := range w.mazeTables(name, k.data) {
				out[`D:\Exports\`+t.Name+`_`+day+`.csv`] = csvOf(t, "\r\n")
			}
		case "source":
			root := w.newFake(name, "src-root").pick([]string{"/srv/src/" + org, "/opt/src", "/srv/checkout", "/opt/" + org, "/var/lib/builds/" + org + "/src"})
			if k.lin != nil && w.newFake(name, "src-home").r.Intn(3) == 0 {
				root = "/home/" + k.lin.login + "/src"
			}
			if k.win != nil {
				root = `C:\BuildAgent\work\` + strconv.Itoa(1+int(w.mazeHash(name, "agent")%9)) + `\s`
			}
			for p, c := range w.mazeRepos(name, org, root, w.mazeRepoNames(k.repos), k.win != nil, h) {
				out[p] = c
			}
		}
	}
	return out
}

// backupPlan is how a backup server keeps a generated database host's dumps: which host, where
// the dumps and exports land and under what names, how long they stay, and when the database host
// pushes them to its rsync daemon (after its own dump, as postgres).
type backupPlan struct {
	w              *World
	src, db, owner string
	tables         []shell.PGTable
	root, layout   string // the daemon's module path; the time stamp in names, as Go writes it
	sep            string // between a table's name and the stamp in an export's name
	style          int    // 0: root/src/stamp/db.sql, 1: root/src/db_stamp.sql, 2: root/postgres/nightly/src-db-stamp.sql
	csv            bool
	min, hour      int
	keep           int
	mod, user      string // the daemon's module and the account the database host pushes as
}

// took is how long the night of t's pg_dump ran before its push began.
func (b *backupPlan) took(t time.Time) time.Duration {
	return time.Duration(6+b.w.mazeHash(b.src, t.Format(time.DateOnly), "dump time")%40) * time.Second
}

// dateFmt is a Go time layout as date(1) writes it.
var dateFmt = map[string]string{"2006-01-02": "%F", "20060102": "%Y%m%d", "2006-01-02_1504": "%F_%H%M", "20060102T1504": "%Y%m%dT%H%M"}

// sqlPath and csvDir are where the plan's dump of a night and its exports land, under its root.
func (b *backupPlan) sqlPath(stamp string) string {
	switch b.style {
	case 0:
		return path.Join(b.root, b.src, stamp, b.db+".sql")
	case 1:
		return path.Join(b.root, b.src, b.db+"_"+stamp+".sql")
	}
	return path.Join(b.root, "postgres", "nightly", b.src+"-"+b.db+"-"+stamp+".sql")
}

func (b *backupPlan) csvDir(stamp string) string {
	switch b.style {
	case 0:
		return path.Join(b.root, b.src, stamp)
	case 1:
		return path.Join(b.root, b.src, "exports")
	}
	return path.Join(b.root, "exports", b.src)
}

// backupKinds are the kinds whose hosts keep a database host's dumps: no database of their own,
// customer data, and an rsync daemon to take the pushes.
func (w *World) backupKinds() []*mazeKind {
	var out []*mazeKind
	for _, k := range w.maze.kinds {
		if k.lin != nil && !k.db && (slices.Contains(k.data, "customers") || slices.Contains(k.data, "cards")) && strings.Contains(string(k.raw), "rsync --daemon") {
			out = append(out, k)
		}
	}
	return out
}

// pairNum is the number of the database host a backup host of kind b numbered n keeps the dumps of,
// among the hosts of kind d: a permutation of 02-99, so each database host has one such backup
// host per backup kind, found by pairInv.
func (w *World) pairNum(b, d string, n int) int {
	x := w.mazeHash("backup pair", b, d)
	mul := []int{3, 5, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61}[x%16] // prime to 98
	return 2 + ((n-2)*mul+int(x>>8%98))%98
}

func (w *World) pairInv(b, d string, m int) int {
	for n := 2; n < 100; n++ {
		if w.pairNum(b, d, n) == m {
			return n
		}
	}
	return 0
}

// mazeBackupSrc is the database host whose dumps the generated backup host name keeps, "" if it keeps none.
func (w *World) mazeBackupSrc(k *mazeKind, name string) string {
	var dbs []*mazeKind
	for _, o := range w.maze.kinds {
		if o.lin != nil && o.db {
			dbs = append(dbs, o)
		}
	}
	_, n, _ := w.mazeKindOf(name)
	if len(dbs) == 0 || !slices.Contains(w.backupKinds(), k) {
		return ""
	}
	o := dbs[w.newFake(name, "backups").r.Intn(len(dbs))]
	return w.mazeNamed(o.prefix, w.pairNum(k.prefix, o.prefix, n))
}

// mazeBackupsOf are the generated backup hosts the database host src pushes its dumps to.
func (w *World) mazeBackupsOf(src string) []string {
	d, n, ok := w.mazeKindOf(src)
	if !ok || !d.db {
		return nil
	}
	var out []string
	for _, k := range w.backupKinds() {
		if m := w.pairInv(k.prefix, d.prefix, n); m > 0 {
			if b := w.mazeNamed(k.prefix, m); strings.EqualFold(w.mazeBackupSrc(k, b), src) {
				out = append(out, b)
			}
		}
	}
	return out
}

// mazeBackupPlan is the plan of the backup host name of kind k.
func (w *World) mazeBackupPlan(k *mazeKind, name string) *backupPlan {
	f := w.newFake(name, "backup plan")
	p := &backupPlan{w: w, src: strings.ToLower(name), owner: "postgres", db: strings.ToLower(w.AD.NetBIOS) + "_customers"}
	if src := w.mazeBackupSrc(k, name); src != "" {
		pg := w.MazeDB(src)
		p.src, p.owner, p.db, p.tables = src, pg.User, pg.Database, pg.Tables
	} else {
		p.tables = w.mazeTables(p.src, k.data)
	}
	p.min, p.hour, p.keep = f.r.Intn(60), 2+f.r.Intn(3), 7+f.r.Intn(8)
	if f.r.Intn(2) == 0 {
		p.min = 5 * f.r.Intn(12)
	}
	p.layout = f.pick([]string{"2006-01-02", "20060102", "2006-01-02_1504", "20060102T1504"})
	p.root = f.pick([]string{"/srv/backups", "/backup", "/data/backups", "/srv/dumps", "/var/backups/pg", "/srv/backup"})
	p.style, p.csv, p.sep = f.r.Intn(3), f.r.Intn(3) > 0, f.pick([]string{"_", "-"})
	r := w.newFake(name, "rsyncd")
	p.mod, p.user = r.pick([]string{"backups", "dumps", "pg", "data", "nightly"}), r.pick([]string{"backup", "rsync", "pgdump", "dbbackup"})
	return p
}

// mazeBackups are a backup server's dumps and exports of a generated database host, as the database
// host pushes them: the source host's own database, so the dump matches the server it names. The
// latest night's dump is in clear; the nights before were gzipped by the host's own job and rotate
// out (sized only, on h).
func (w *World) mazeBackups(name string, k *mazeKind, out map[string]string, h *shell.Host) {
	p, f := w.mazeBackupPlan(k, name), w.newFake(name, "backup files")
	runs := lastRuns(fmt.Sprintf("%d %d * * *", p.min, p.hour), time.Now().UTC(), p.keep)
	dump := dumpOf(w.pgVersion(), p.owner, p.tables)
	for i, t := range runs {
		stamp, at := t.Format(p.layout), t.Add(p.took(t)+time.Second).Unix()
		sql := p.sqlPath(stamp)
		if i == len(runs)-1 {
			out[sql] = dump
			if h != nil {
				h.Mtimes[sql] = at
			}
		} else if h != nil {
			h.Sizes[sql+".gz"], h.Mtimes[sql+".gz"] = int64(len(dump)*(90+f.r.Intn(20))/100/(4+f.r.Intn(2))), at
		}
		if p.csv && i == len(runs)-1 {
			for _, t := range p.tables {
				if len(t.Rows) > 0 {
					out[path.Join(p.csvDir(stamp), t.Name+p.sep+stamp+".csv")] = csvOf(t, "\n")
				}
			}
		}
	}
	if f.r.Intn(2) == 0 {
		out[path.Join(p.root, f.pick([]string{"README", "README.txt", "RETENTION"}))] = fmt.Sprintf(f.pick([]string{
			"Dumps from %[1]s land here nightly (pg_dump, plain, pushed to the %[3]s module), gzipped after a day. %[2]d days kept.\n",
			"%[1]s -> here, every night (rsync module %[3]s). Retention %[2]d days, older ones go to cold storage (when it works).\n",
			"pg dumps of %[1]s\nkeep: %[2]d days (gzip after 1)\nrestore: psql -d <db> -f <file>  (gunzip first)\n"}), p.src, p.keep, p.mod)
	}
	if h != nil { // what keeps the folder: yesterday's dumps gzipped, old ones and old exports gone
		m := f.r.Intn(60)
		cron := f.pick([]string{"", "# compress yesterday's dumps, expire old ones\n", "# housekeeping for " + p.root + "\n"}) + f.pick([]string{"", "SHELL=/bin/sh\n", "MAILTO=root\n"}) +
			fmt.Sprintf("%d %d * * * root find %s -name '*.sql' -mtime +0 -exec gzip -9 {} +\n%d %d * * * root find %s -name '*.gz' -mtime +%d -delete\n",
				m, 8+f.r.Intn(3), p.root, (m+20)%60, 11+f.r.Intn(2), p.root, p.keep)
		if p.csv {
			cron += fmt.Sprintf("%d %d * * * root find %s -name '*.csv' -mtime +0 -delete\n", (m+35)%60, 11+f.r.Intn(2), p.root)
		}
		cf := "/etc/cron.d/" + f.pick([]string{"backup-housekeeping", "dump-rotate", "gzip-dumps", "prune-backups"})
		h.Files[cf], h.Meta[cf] = cron, "0644 root root"
	}
}

// vocab is one of the company's words for something, or fallback if the persona gives none.
func vocab(f fake, words []string, fallback string) string {
	if len(words) == 0 {
		return fallback
	}
	return f.pick(words)
}
