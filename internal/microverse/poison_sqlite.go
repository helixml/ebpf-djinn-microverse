package microverse

import "encoding/binary"

// poison_sqlite.go — a tiny pure-Go SQLite3 writer for the fake identity /
// credential dumps. The generated .sqlite files are real, queryable SQLite
// databases (single table, no indexes beyond the implicit rowid primary key)
// so `file`, sqlite tooling and byte-level inspection all agree they are the
// real thing instead of a renamed text stub.

type sqliteVal struct {
	null   bool
	isText bool
	i      int64
	s      string
}

func sText(s string) sqliteVal { return sqliteVal{isText: true, s: s} }
func sInt(i int64) sqliteVal   { return sqliteVal{i: i} }

func sqliteVarint(dst []byte, v uint64) []byte {
	if v <= 0x7f {
		return append(dst, byte(v))
	}
	var buf [9]byte
	n := 0
	// Produce groups, most-significant first. A 9-byte varint uses all 64 bits
	// in the first byte; shorter values use normal 7-bit groups.
	if v > 0x00ffffffffffffff {
		buf[8] = byte(v)
		v >>= 8
		for i := 7; i >= 0; i-- {
			buf[i] = byte(v&0x7f) | 0x80
			v >>= 7
		}
		return append(dst, buf[:9]...)
	}
	for v > 0 {
		buf[n] = byte(v & 0x7f)
		v >>= 7
		n++
	}
	for i := n - 1; i >= 0; i-- {
		b := buf[i]
		if i > 0 {
			b |= 0x80
		}
		dst = append(dst, b)
	}
	return dst
}

func sqliteVarintLen(v uint64) int {
	n := 1
	for v >>= 7; v > 0; v >>= 7 {
		n++
	}
	return n
}

func sqliteSerial(v sqliteVal) (serial uint64, data []byte) {
	if v.null {
		return 0, nil
	}
	if v.isText {
		return uint64(13 + 2*len(v.s)), []byte(v.s)
	}
	// Integer serial types, smallest that fits.
	need := int64(1)
	switch {
	case v.i >= -128 && v.i <= 127:
		need = 1
	case v.i >= -32768 && v.i <= 32767:
		need = 2
	case v.i >= -8388608 && v.i <= 8388607:
		need = 3
	case v.i >= -2147483648 && v.i <= 2147483647:
		need = 4
	case v.i >= -140737488355328 && v.i <= 140737488355327:
		need = 6
	default:
		need = 8
	}
	serial = uint64(need)
	u := uint64(v.i)
	for n := int64(0); n < need; n++ {
		data = append(data, byte(u))
		u >>= 8
	}
	// SQLite integers are big-endian in the record payload.
	for i, j := 0, len(data)-1; i < j; i, j = i+1, j-1 {
		data[i], data[j] = data[j], data[i]
	}
	return serial, data
}

func sqliteRecord(vals []sqliteVal) []byte {
	serials := make([]uint64, len(vals))
	datas := make([][]byte, len(vals))
	bodyLen := 0
	for i, v := range vals {
		serials[i], datas[i] = sqliteSerial(v)
		bodyLen += len(datas[i])
	}
	// Header = varint(header_size) + type varints; header_size depends on its
	// own varint length.
	typeLen := 0
	for _, s := range serials {
		typeLen += sqliteVarintLen(s)
	}
	hdrSize := typeLen + 1
	if hdrSize >= 128 {
		hdrSize = typeLen + sqliteVarintLen(uint64(typeLen+2))
	}
	out := make([]byte, 0, hdrSize+bodyLen)
	out = sqliteVarint(out, uint64(hdrSize))
	for _, s := range serials {
		out = sqliteVarint(out, s)
	}
	for _, d := range datas {
		out = append(out, d...)
	}
	return out
}

const sqlitePageSize = 4096

func sqliteLeafPage(cells [][]byte, rowids []int64) ([]byte, int64, bool) {
	page := make([]byte, sqlitePageSize)
	contentStart := sqlitePageSize
	offsets := make([]int, 0, len(cells))
	var maxRowid int64
	for i, cell := range cells {
		if 8+2*(len(offsets)+1) > contentStart-len(cell) {
			return nil, 0, false
		}
		contentStart -= len(cell)
		copy(page[contentStart:], cell)
		offsets = append(offsets, contentStart)
		if rowids[i] > maxRowid {
			maxRowid = rowids[i]
		}
	}
	page[0] = 0x0D // table leaf
	binary.BigEndian.PutUint16(page[1:3], 0)
	binary.BigEndian.PutUint16(page[3:5], uint16(len(offsets)))
	binary.BigEndian.PutUint16(page[5:7], uint16(contentStart))
	page[7] = 0
	for i, off := range offsets {
		binary.BigEndian.PutUint16(page[8+2*i:10+2*i], uint16(off))
	}
	return page, maxRowid, true
}

type sqliteChild struct {
	num      int
	maxRowid int64
}

func sqliteInteriorPage(children []sqliteChild) []byte {
	page := make([]byte, sqlitePageSize)
	contentStart := sqlitePageSize
	offsets := make([]int, 0, len(children)-1)
	for i := 0; i < len(children)-1; i++ {
		ch := children[i]
		cell := make([]byte, 0, 4+9)
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], uint32(ch.num))
		cell = append(cell, tmp[:]...)
		cell = sqliteVarint(cell, uint64(ch.maxRowid))
		contentStart -= len(cell)
		copy(page[contentStart:], cell)
		offsets = append(offsets, contentStart)
	}
	page[0] = 0x05 // table interior
	binary.BigEndian.PutUint16(page[1:3], 0)
	binary.BigEndian.PutUint16(page[3:5], uint16(len(offsets)))
	binary.BigEndian.PutUint16(page[5:7], uint16(contentStart))
	page[7] = 0
	rightmost := children[len(children)-1].num
	binary.BigEndian.PutUint32(page[8:12], uint32(rightmost))
	for i, off := range offsets {
		binary.BigEndian.PutUint16(page[12+2*i:14+2*i], uint16(off))
	}
	return page
}

// sqliteBuildDB returns the raw SQLite database bytes for one table. Rows are
// []sqliteVal in CREATE TABLE column order.
func sqliteBuildDB(table, createSQL string, rows [][]sqliteVal) string {
	// Build leaf cells in rowid order, packing rows greedily into pages.
	var leafCells [][]byte
	var leafRowids []int64
	i := 0
	for i < len(rows) {
		groupCells := make([][]byte, 0, 128)
		groupRowids := make([]int64, 0, 128)
		used := 8 // leaf page header
		for i < len(rows) {
			record := sqliteRecord(rows[i])
			rowid := int64(i + 1)
			cell := make([]byte, 0, 10+len(record))
			cell = sqliteVarint(cell, uint64(len(record)))
			cell = sqliteVarint(cell, uint64(rowid))
			cell = append(cell, record...)
			// Adding this cell extends the pointer array by 2 bytes and the
			// cell content by len(cell).
			if used+2+len(cell) > sqlitePageSize {
				if len(groupCells) == 0 {
					return ""
				}
				break
			}
			used += 2 + len(cell)
			groupCells = append(groupCells, cell)
			groupRowids = append(groupRowids, rowid)
			i++
		}
		page, maxRowid, ok := sqliteLeafPage(groupCells, groupRowids)
		if !ok {
			return ""
		}
		leafCells = append(leafCells, page)
		leafRowids = append(leafRowids, maxRowid)
	}
	if len(leafCells) == 0 {
		// Empty table: one empty leaf page.
		page, _, _ := sqliteLeafPage(nil, nil)
		leafCells = append(leafCells, page)
		leafRowids = append(leafRowids, 0)
	}

	pages := map[int][]byte{}
	rootPage := 2
	var current []sqliteChild
	nextPage := 3
	if len(leafCells) == 1 {
		pages[2] = leafCells[0]
		nextPage = 3
	} else {
		for idx, data := range leafCells {
			num := nextPage
			nextPage++
			pages[num] = data
			current = append(current, sqliteChild{num: num, maxRowid: leafRowids[idx]})
		}
		// Build interior levels.
		for len(current) > 1 {
			var groups [][]sqliteChild
			cur := []sqliteChild{current[0]}
			for _, ch := range current[1:] {
				trial := append(append([]sqliteChild{}, cur...), ch)
				if len(trial) >= 2 && interiorFits(sqliteInteriorPage(trial)) {
					cur = trial
				} else {
					groups = append(groups, cur)
					cur = []sqliteChild{ch}
				}
			}
			groups = append(groups, cur)
			// Avoid a single-child trailing group by borrowing one child from
			// the previous (full) page.
			if len(groups) > 1 && len(groups[len(groups)-1]) == 1 {
				prev := groups[len(groups)-2]
				if len(prev) > 2 {
					borrowed := prev[len(prev)-1]
					groups[len(groups)-2] = prev[:len(prev)-1]
					groups[len(groups)-1] = append([]sqliteChild{borrowed}, groups[len(groups)-1]...)
				}
			}
			var next []sqliteChild
			finalRoot := len(groups) == 1
			for _, g := range groups {
				px := sqliteInteriorPage(g)
				maxID := int64(0)
				for _, ch := range g {
					if ch.maxRowid > maxID {
						maxID = ch.maxRowid
					}
				}
				num := nextPage
				if finalRoot {
					num = 2
					rootPage = 2
				} else {
					nextPage++
				}
				pages[num] = px
				next = append(next, sqliteChild{num: num, maxRowid: maxID})
			}
			current = next
		}
	}
	_ = rootPage

	// Build page 1: database header + sqlite_master leaf holding one schema row.
	schemaVals := []sqliteVal{
		sText("table"), sText(table), sText(table), sInt(2), sText(createSQL),
	}
	rec := sqliteRecord(schemaVals)
	cell := make([]byte, 0, 10+len(rec))
	cell = sqliteVarint(cell, uint64(len(rec)))
	cell = sqliteVarint(cell, 1)
	cell = append(cell, rec...)
	page1 := make([]byte, sqlitePageSize)
	// Page 1 b-tree header lives at offset 100.
	contentStart := sqlitePageSize - len(cell)
	copy(page1[contentStart:], cell)
	page1[100] = 0x0D
	binary.BigEndian.PutUint16(page1[101:103], 0)
	binary.BigEndian.PutUint16(page1[103:105], 1)
	binary.BigEndian.PutUint16(page1[105:107], uint16(contentStart))
	page1[107] = 0
	binary.BigEndian.PutUint16(page1[108:110], uint16(contentStart))
	pages[1] = page1

	maxPage := 2
	for num := range pages {
		if num > maxPage {
			maxPage = num
		}
	}
	// Fill database header.
	copy(page1[0:16], "SQLite format 3\x00")
	binary.BigEndian.PutUint16(page1[16:18], sqlitePageSize)
	page1[18] = 1 // write version
	page1[19] = 1 // read version
	page1[20] = 0 // reserved
	page1[21] = 64
	page1[22] = 32
	page1[23] = 32
	binary.BigEndian.PutUint32(page1[24:28], 1)
	binary.BigEndian.PutUint32(page1[28:32], uint32(maxPage))
	binary.BigEndian.PutUint32(page1[32:36], 0)
	binary.BigEndian.PutUint32(page1[36:40], 0)
	binary.BigEndian.PutUint32(page1[40:44], 1)
	binary.BigEndian.PutUint32(page1[44:48], 4)
	binary.BigEndian.PutUint32(page1[48:52], 0)
	binary.BigEndian.PutUint32(page1[52:56], 0)
	binary.BigEndian.PutUint32(page1[56:60], 1) // UTF-8
	binary.BigEndian.PutUint32(page1[60:64], 0)
	binary.BigEndian.PutUint32(page1[64:68], 0)
	binary.BigEndian.PutUint32(page1[68:72], 0)
	binary.BigEndian.PutUint32(page1[92:96], 1)
	binary.BigEndian.PutUint32(page1[96:100], 3045000)

	out := make([]byte, maxPage*sqlitePageSize)
	for num := 1; num <= maxPage; num++ {
		if p, ok := pages[num]; ok {
			copy(out[(num-1)*sqlitePageSize:num*sqlitePageSize], p)
		}
	}
	return string(out)
}

// interiorFits reports whether an interior page built from its cells has no
// pointer-array / cell-content overlap (used by the partitioner).
func interiorFits(page []byte) bool {
	if len(page) != sqlitePageSize {
		return false
	}
	numCells := int(binary.BigEndian.Uint16(page[3:5]))
	contentStart := int(binary.BigEndian.Uint16(page[5:7]))
	return 12+2*numCells <= contentStart
}

func (d *poisonDataset) buildPeopleSQLite() string {
	create := `CREATE TABLE customers(id INTEGER PRIMARY KEY, first_name TEXT, last_name TEXT, email TEXT NOT NULL, phone TEXT, date_of_birth TEXT, address_line1 TEXT, address_line2 TEXT, city TEXT, state TEXT, postal_code TEXT, country TEXT, signup_ip TEXT, created_at TEXT, last_login TEXT, status TEXT)`
	rows := make([][]sqliteVal, 0, len(d.people))
	for _, p := range d.people {
		rows = append(rows, []sqliteVal{
			sInt(int64(p.ID)), sText(p.First), sText(p.Last), sText(p.Email), sText(p.Phone),
			sText(p.DOB), sText(p.Addr1), sText(p.Addr2), sText(p.City), sText(p.State),
			sText(p.Postal), sText(p.Country), sText(p.SignupIP), sText(p.Created),
			sText(p.LastLogin), sText(p.Status),
		})
	}
	return sqliteBuildDB("customers", create, rows)
}

func (d *poisonDataset) buildCredsSQLite() string {
	create := `CREATE TABLE credentials(id INTEGER PRIMARY KEY, email TEXT NOT NULL, username TEXT, password TEXT, password_hash TEXT, hash_type TEXT, source TEXT, first_seen TEXT, last_seen TEXT, status TEXT)`
	rows := make([][]sqliteVal, 0, len(d.creds))
	for _, c := range d.creds {
		rows = append(rows, []sqliteVal{
			sInt(int64(c.ID)), sText(c.Email), sText(c.Username), sText(c.Password),
			sText(c.PasswordHash), sText(c.HashType), sText(c.Source), sText(c.FirstSeen),
			sText(c.LastSeen), sText(c.Status),
		})
	}
	return sqliteBuildDB("credentials", create, rows)
}
