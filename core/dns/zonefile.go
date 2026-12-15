package dns

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Export formats for a domain's records.
const (
	FormatBIND = "bind" // RFC 1035 zone file: Cloudflare, Route 53, DigitalOcean and most panels import it
	FormatCSV  = "csv"
	FormatJSON = "json"
)

// Fqdn returns name with exactly one trailing dot.
func Fqdn(name string) string {
	return strings.TrimSuffix(strings.TrimSpace(name), ".") + "."
}

// quoteTXT renders TXT data as one or more quoted strings of at most 255 bytes each (RFC 1035
// §3.3.14), which is how a 2048-bit DKIM key has to be published.
func quoteTXT(value string) string {
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		return strings.ReplaceAll(s, `"`, `\"`)
	}
	var parts []string
	for len(value) > 255 {
		parts = append(parts, `"`+esc(value[:255])+`"`)
		value = value[255:]
	}
	parts = append(parts, `"`+esc(value)+`"`)
	return strings.Join(parts, " ")
}

// ExportBIND renders records as a zone file fragment with absolute names.
func ExportBIND(domainName string, records []Record, now time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "; Mailvex DNS records for %s\n", domainName)
	fmt.Fprintf(&b, "; Generated %s. Import this file into your DNS provider\n", now.UTC().Format(time.RFC3339))
	b.WriteString("; (Cloudflare: DNS > Records > Import and Export) or copy the lines into your zone.\n")
	b.WriteString("; If the domain already has an SPF (v=spf1) record, add the include: to it instead of a second one.\n\n")
	for _, r := range records {
		if r.Purpose != "" {
			fmt.Fprintf(&b, "; %s%s\n", r.Purpose, map[bool]string{true: " (required)", false: ""}[r.Required])
		}
		ttl := r.TTL
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		switch strings.ToUpper(r.Type) {
		case "TXT":
			fmt.Fprintf(&b, "%s\t%d\tIN\tTXT\t%s\n", Fqdn(r.Name), ttl, quoteTXT(r.Value))
		case "MX":
			fmt.Fprintf(&b, "%s\t%d\tIN\tMX\t%d %s\n", Fqdn(r.Name), ttl, r.Priority, Fqdn(r.Value))
		case "CNAME":
			fmt.Fprintf(&b, "%s\t%d\tIN\tCNAME\t%s\n", Fqdn(r.Name), ttl, Fqdn(r.Value))
		default:
			fmt.Fprintf(&b, "%s\t%d\tIN\t%s\t%s\n", Fqdn(r.Name), ttl, strings.ToUpper(r.Type), r.Value)
		}
	}
	return b.Bytes()
}

// ExportCSV renders records as CSV with a header row; status is included when given.
func ExportCSV(records []Record, status map[string]string) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"type", "name", "value", "priority", "ttl", "purpose", "required", "status"})
	for _, r := range records {
		prio := ""
		if strings.EqualFold(r.Type, "MX") {
			prio = strconv.Itoa(r.Priority)
		}
		_ = w.Write([]string{r.Type, r.Name, r.Value, prio, strconv.Itoa(r.TTL), r.Purpose, strconv.FormatBool(r.Required), status[RecordKey(r.Type, r.Name, r.Value)]})
	}
	w.Flush()
	return b.Bytes()
}

// RecordKey identifies a record by type, name and value (case-insensitive name).
func RecordKey(recordType, name, value string) string {
	return strings.ToUpper(recordType) + "|" + strings.ToLower(strings.TrimSuffix(name, ".")) + "|" + value
}

// ParseZone reads DNS records from a BIND zone file, a CSV export (header row with type, name and
// value or content columns) or JSON (a Mailvex export, a list of records, or a Cloudflare API
// response). The format is detected from the content when format is empty.
func ParseZone(data []byte, format, origin string) ([]Record, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("the file is empty")
	}
	if format == "" {
		switch {
		case trimmed[0] == '{' || trimmed[0] == '[':
			format = FormatJSON
		case looksLikeCSV(trimmed):
			format = FormatCSV
		default:
			format = FormatBIND
		}
	}
	switch strings.ToLower(format) {
	case FormatJSON:
		return parseJSONZone(trimmed)
	case FormatCSV:
		return parseCSVZone(trimmed)
	case FormatBIND, "zone", "txt":
		return parseBIND(trimmed, origin)
	}
	return nil, fmt.Errorf("unknown format %q (use bind, csv or json)", format)
}

func looksLikeCSV(data []byte) bool {
	first, _, _ := bytes.Cut(data, []byte("\n"))
	h := strings.ToLower(string(first))
	return strings.Contains(h, ",") && strings.Contains(h, "type") && strings.Contains(h, "name")
}

func parseJSONZone(data []byte) ([]Record, error) {
	type jsonRec struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Value    string `json:"value"`
		Content  string `json:"content"`
		Expected string `json:"expected_value"`
		Rtype    string `json:"record_type"`
		Priority int    `json:"priority"`
		TTL      int    `json:"ttl"`
	}
	var list []jsonRec
	if data[0] == '[' {
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
	} else {
		var wrap struct {
			Records    []jsonRec `json:"records"`
			Result     []jsonRec `json:"result"`
			DNSRecords []jsonRec `json:"dns_records"`
		}
		if err := json.Unmarshal(data, &wrap); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		list = append(append(append(list, wrap.Records...), wrap.Result...), wrap.DNSRecords...)
	}
	var out []Record
	for _, j := range list {
		r := Record{Type: firstNonEmpty(j.Type, j.Rtype), Name: j.Name, Value: firstNonEmpty(j.Value, j.Content, j.Expected), Priority: j.Priority, TTL: j.TTL}
		r.Type = strings.ToUpper(r.Type)
		if r.Type == "" || r.Name == "" {
			continue
		}
		r.Value = normalizeValue(r.Type, r.Value)
		out = append(out, r)
	}
	return out, nil
}

func parseCSVZone(data []byte) ([]Record, error) {
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1 // provider exports leave trailing empty columns out
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV: %w", err)
	}
	if len(rows) < 1 {
		return nil, errors.New("CSV has no header row")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, names ...string) string {
		for _, n := range names {
			if i, ok := col[n]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
		}
		return ""
	}
	if _, ok := col["type"]; !ok {
		return nil, errors.New("CSV needs a 'type' column")
	}
	var out []Record
	for _, row := range rows[1:] {
		r := Record{Type: strings.ToUpper(get(row, "type", "record_type")), Name: get(row, "name", "host"), Value: get(row, "value", "content", "data", "expected_value")}
		if r.Type == "" || r.Name == "" {
			continue
		}
		r.Priority, _ = strconv.Atoi(get(row, "priority"))
		r.TTL, _ = strconv.Atoi(get(row, "ttl"))
		r.Value = normalizeValue(r.Type, r.Value)
		out = append(out, r)
	}
	return out, nil
}

// parseBIND reads the subset of RFC 1035 master-file syntax DNS panels export: $ORIGIN/$TTL,
// @, relative and absolute names, omitted owner names, optional TTL and class, parentheses
// spanning lines and multi-string TXT data.
func parseBIND(data []byte, origin string) ([]Record, error) {
	origin = strings.TrimSuffix(origin, ".")
	var out []Record
	lastName := origin
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var pending strings.Builder
	depth := 0
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := stripComment(sc.Text())
		depth += strings.Count(line, "(") - strings.Count(line, ")")
		if pending.Len() > 0 {
			pending.WriteString(" ")
		}
		pending.WriteString(line)
		if depth > 0 {
			continue
		}
		entry := strings.NewReplacer("(", " ", ")", " ").Replace(pending.String())
		pending.Reset()
		depth = 0
		if strings.TrimSpace(entry) == "" {
			continue
		}
		startsBlank := entry[0] == ' ' || entry[0] == '\t'
		toks, err := tokenize(entry)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if len(toks) == 0 {
			continue
		}
		switch strings.ToUpper(toks[0].text) {
		case "$ORIGIN":
			if len(toks) > 1 {
				origin = strings.TrimSuffix(toks[1].text, ".")
			}
			continue
		case "$TTL", "$INCLUDE", "$GENERATE":
			continue
		}
		name := lastName
		if !startsBlank {
			name = absName(toks[0].text, origin)
			toks = toks[1:]
		}
		lastName = name
		ttl := 0
		// optional TTL and class, in either order
		for len(toks) > 0 {
			t := strings.ToUpper(toks[0].text)
			if n, err := strconv.Atoi(t); err == nil && !toks[0].quoted {
				ttl = n
				toks = toks[1:]
				continue
			}
			if t == "IN" || t == "CH" || t == "HS" {
				toks = toks[1:]
				continue
			}
			break
		}
		if len(toks) < 2 {
			continue
		}
		rtype := strings.ToUpper(toks[0].text)
		rdata := toks[1:]
		rec := Record{Type: rtype, Name: name, TTL: ttl}
		switch rtype {
		case "TXT", "SPF":
			var sb strings.Builder
			for _, t := range rdata {
				sb.WriteString(t.text)
			}
			rec.Type = "TXT"
			rec.Value = sb.String()
		case "MX":
			if len(rdata) < 2 {
				continue
			}
			rec.Priority, _ = strconv.Atoi(rdata[0].text)
			rec.Value = strings.TrimSuffix(absName(rdata[1].text, origin), ".")
		case "CNAME", "NS", "PTR":
			rec.Value = strings.TrimSuffix(absName(rdata[0].text, origin), ".")
		default:
			var parts []string
			for _, t := range rdata {
				parts = append(parts, t.text)
			}
			rec.Value = strings.Join(parts, " ")
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func absName(n, origin string) string {
	if n == "@" {
		return origin
	}
	if strings.HasSuffix(n, ".") {
		return strings.TrimSuffix(n, ".")
	}
	if origin == "" {
		return n
	}
	return n + "." + origin
}

func stripComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				return line[:i]
			}
		}
	}
	return line
}

type token struct {
	text   string
	quoted bool
}

func tokenize(s string) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '"' {
			var sb strings.Builder
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					sb.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					closed = true
					i++
					break
				}
				sb.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, errors.New("unterminated quoted string")
			}
			out = append(out, token{text: sb.String(), quoted: true})
			continue
		}
		j := i
		for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' && s[j] != '"' {
			j++
		}
		out = append(out, token{text: s[i:j]})
		i = j
	}
	return out, nil
}

// normalizeValue strips the quoting providers put around TXT data and the trailing dot on hosts.
func normalizeValue(rtype, v string) string {
	v = strings.TrimSpace(v)
	switch rtype {
	case "TXT", "SPF":
		if strings.HasPrefix(v, `"`) {
			if toks, err := tokenize(v); err == nil {
				var sb strings.Builder
				for _, t := range toks {
					sb.WriteString(t.text)
				}
				return sb.String()
			}
		}
		return v
	case "MX":
		// "10 mx.example.com." in a single value column
		if f := strings.Fields(v); len(f) == 2 {
			if _, err := strconv.Atoi(f[0]); err == nil {
				return strings.TrimSuffix(f[1], ".")
			}
		}
	}
	return strings.TrimSuffix(v, ".")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ImportCheck compares one required record against the records found in an imported zone.
type ImportCheck struct {
	Record
	// Status: present, missing, mismatch (a record of that type exists with another value) or
	// conflict (it cannot be published as is, e.g. two SPF records or a CNAME in the way).
	Status    string   `json:"status"`
	Found     []string `json:"found,omitempty"`
	Suggested string   `json:"suggested_value,omitempty"`
	Message   string   `json:"message,omitempty"`
}

// CompareZone checks every required record against what an exported zone holds, saying for
// each whether it is already there and what to change when it is not.
func CompareZone(required []Record, zone []Record, platformHost string) []ImportCheck {
	byName := map[string][]Record{}
	for _, z := range zone {
		n := strings.ToLower(strings.TrimSuffix(z.Name, "."))
		byName[n] = append(byName[n], z)
	}
	ofType := func(name, t string) []Record {
		var out []Record
		for _, z := range byName[strings.ToLower(name)] {
			if strings.EqualFold(z.Type, t) {
				out = append(out, z)
			}
		}
		return out
	}
	values := func(rs []Record) []string {
		var out []string
		for _, r := range rs {
			if strings.EqualFold(r.Type, "MX") {
				out = append(out, fmt.Sprintf("%d %s", r.Priority, r.Value))
			} else {
				out = append(out, r.Value)
			}
		}
		return out
	}

	var checks []ImportCheck
	for _, req := range required {
		c := ImportCheck{Record: req, Status: "missing"}
		cnames := ofType(req.Name, "CNAME")
		switch req.Purpose {
		case PurposeOwnership, PurposeDKIM:
			txts := ofType(req.Name, "TXT")
			c.Found = values(txts)
			for _, t := range txts {
				if compact(t.Value) == compact(req.Value) {
					c.Status = "present"
				}
			}
			if c.Status != "present" && len(txts) > 0 {
				c.Status, c.Suggested = "mismatch", req.Value
				c.Message = "A TXT record exists with a different value: replace it."
			}
		case PurposeSPF, PurposeBounceSPF:
			var spfs []Record
			for _, t := range ofType(req.Name, "TXT") {
				if strings.HasPrefix(strings.ToLower(t.Value), "v=spf1") {
					spfs = append(spfs, t)
				}
			}
			c.Found = values(spfs)
			include := SPFHost(platformHost)
			switch {
			case len(spfs) > 1:
				c.Status, c.Message = "conflict", "More than one SPF record: receivers treat that as an error. Merge them into one."
				c.Suggested = MergeSPF(spfs[0].Value, include)
			case len(spfs) == 1 && spfIncludes(spfs[0].Value, include):
				c.Status = "present"
			case len(spfs) == 1:
				c.Status, c.Suggested = "mismatch", MergeSPF(spfs[0].Value, include)
				c.Message = "The SPF record does not include " + include + ": replace it with the suggested value."
			case req.Purpose == PurposeBounceSPF && len(cnames) > 0:
				c.Status, c.Message = "present", "bounce subdomain is a CNAME, which carries its SPF record"
			}
		case PurposeDMARC:
			txts := ofType(req.Name, "TXT")
			c.Found = values(txts)
			for _, t := range txts {
				if strings.HasPrefix(t.Value, "v=DMARC1") {
					c.Status, c.Message = "present", "existing DMARC policy kept"
				}
			}
		case PurposeBounceMX:
			mxs := ofType(req.Name, "MX")
			c.Found = values(mxs)
			for _, m := range mxs {
				if normHost(m.Value) == normHost(req.Value) {
					c.Status = "present"
				}
			}
			for _, cn := range cnames {
				c.Found = append(c.Found, "CNAME "+cn.Value)
				if normHost(cn.Value) == normHost(BounceHost(platformHost)) {
					c.Status, c.Message = "present", "legacy CNAME setup"
				}
			}
			if c.Status != "present" && (len(mxs) > 0 || len(cnames) > 0) {
				c.Status, c.Message = "mismatch", "bounce subdomain routes mail elsewhere: bounces would not reach Mailvex."
			}
		case PurposeTracking:
			c.Found = values(cnames)
			for _, cn := range cnames {
				if normHost(cn.Value) == normHost(req.Value) {
					c.Status = "present"
				}
			}
			if c.Status != "present" && len(cnames) > 0 {
				c.Status, c.Suggested = "mismatch", req.Value
			} else if c.Status != "present" && len(byName[strings.ToLower(req.Name)]) > 0 {
				c.Status, c.Message = "conflict", "Other records exist at this name; a CNAME cannot sit beside them."
			}
		}
		if c.Status == "missing" && req.Type != "CNAME" && len(cnames) > 0 && req.Purpose != PurposeBounceSPF {
			c.Status, c.Message = "conflict", "A CNAME exists at this name; no other record can be added beside it."
		}
		checks = append(checks, c)
	}
	return checks
}

func compact(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// MergeSPF adds include:<host> to an existing SPF record, before its final all mechanism, or
// returns it unchanged when it already includes host.
func MergeSPF(existing, host string) string {
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return ExpectedSPF(host)
	}
	if spfIncludes(existing, host) {
		return existing
	}
	terms := strings.Fields(existing)
	out := make([]string, 0, len(terms)+1)
	inserted := false
	for _, t := range terms {
		lower := strings.ToLower(strings.TrimLeft(t, "+-~?"))
		if !inserted && (lower == "all" || strings.HasPrefix(lower, "redirect=")) {
			out = append(out, "include:"+host)
			inserted = true
		}
		out = append(out, t)
	}
	if !inserted {
		out = append(out, "include:"+host)
	}
	return strings.Join(out, " ")
}

// ReadAllLimited reads at most limit bytes, failing when there are more.
func ReadAllLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file is larger than %d bytes", limit)
	}
	return data, nil
}
