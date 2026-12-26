module zonecheck

const classes = ['IN', 'CH', 'HS', 'CS']

const types = ['A', 'A6', 'AAAA', 'AFSDB', 'ALIAS', 'AMTRELAY', 'ANAME', 'APL', 'ATMA', 'AVC',
	'CAA', 'CDNSKEY', 'CDS', 'CERT', 'CNAME', 'CSYNC', 'DHCID', 'DLV', 'DNAME', 'DNSKEY', 'DOA',
	'DS', 'DSYNC', 'EID', 'EUI48', 'EUI64', 'GPOS', 'HINFO', 'HIP', 'HTTPS', 'IPSECKEY', 'ISDN',
	'KEY', 'KX', 'L32', 'L64', 'LOC', 'LP', 'MB', 'MG', 'MINFO', 'MR', 'MX', 'NAPTR', 'NID', 'NS',
	'NSAP', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'OPENPGPKEY', 'PTR', 'PX', 'RESINFO', 'RKEY', 'RP',
	'RRSIG', 'RT', 'SIG', 'SMIMEA', 'SOA', 'SPF', 'SRV', 'SSHFP', 'SVCB', 'TA', 'TKEY', 'TLSA',
	'TSIG', 'TXT', 'URI', 'WALLET', 'WKS', 'X25', 'ZONEMD']

// Entry is one instruction or record of the file, which brackets can spread over several lines.
struct Entry {
mut:
	tokens  []Value
	at_edge bool // whether the first token stands at the edge of its line
	comment string
}

struct Parser {
mut:
	origin       string
	zone         string
	owner        ?Value
	owner_origin string
	default_ttl  ?i64
	last_ttl     ?i64
	records      []Record
	findings     []Finding
}

// Head is what stands between the name of a record and its values.
struct Head {
	kind   string
	ttl    ?i64
	values []Value
}

// parse reads the records of a zone file without checking them.
pub fn parse(text string, options Options) Zone {
	origin := options.origin.trim('.').to_lower()
	start := if origin == '' { unknown } else { origin }
	mut parser := Parser{
		origin: start
		zone:   start
	}
	for entry in parser.entries(text.trim_string_left('\ufeff')) {
		first := entry.tokens[0]
		if entry.at_edge && !first.quoted && first.text.starts_with('$') {
			parser.instruction(entry)
		} else {
			parser.record(entry)
		}
	}
	return Zone{
		origin:   parser.zone
		records:  parser.records
		findings: parser.findings
	}
}

fn (mut p Parser) syntax(line int, message string) {
	p.findings << Finding{line, 'syntax', message}
}

// entries cuts the text into tokens and puts those of one record together.
fn (mut p Parser) entries(text string) []Entry {
	mut entries := []Entry{}
	mut entry := Entry{}
	mut line := 1
	mut line_start := 0
	mut depth := 0
	mut opened := 0
	mut i := 0
	for i < text.len {
		match text[i] {
			`\n` {
				i++
				line++
				line_start = i
				if depth == 0 {
					if entry.tokens.len > 0 {
						entries << entry
					}
					entry = Entry{}
				}
			}
			` `, `\t`, `\r`, `\v`, `\f` {
				i++
			}
			`;` {
				start := i
				for i < text.len && text[i] != `\n` {
					i++
				}
				if entry.tokens.len > 0 && entry.comment == '' {
					entry.comment = text[start..i].trim_right('\r')
				}
			}
			`(` {
				if depth == 0 {
					opened = line
				}
				depth++
				i++
			}
			`)` {
				if depth == 0 {
					p.syntax(line, 'This bracket closes nothing. Remove it.')
				} else {
					depth--
				}
				i++
			}
			else {
				if entry.tokens.len == 0 {
					entry.at_edge = i == line_start
				}
				quoted := text[i] == `"`
				if quoted {
					i++
				}
				start := i
				for i < text.len && !ends_token(text[i], quoted) {
					// a backslash takes the next character with it
					i += if text[i] == `\\` && i + 1 < text.len && text[i + 1] != `\n` {
						2
					} else {
						1
					}
				}
				entry.tokens << Value{
					text:   text[start..i].trim_right('\r')
					line:   line
					quoted: quoted
				}
				if quoted && i < text.len && text[i] == `"` {
					i++
				} else if quoted {
					p.syntax(line, 'The closing quotation mark is missing. Add it.')
				}
			}
		}
	}
	if depth > 0 {
		p.syntax(opened, 'This bracket is never closed, so the rest of the file is read as one record. Close it with “)”.')
	}
	if entry.tokens.len > 0 {
		entries << entry
	}
	return entries
}

fn ends_token(c u8, quoted bool) bool {
	return if quoted { c in [`"`, `\n`] } else { c in [` `, `\t`, `\r`, `\n`, `;`, `(`, `)`, `"`] }
}

fn (mut p Parser) instruction(entry Entry) {
	first := entry.tokens[0]
	value := if entry.tokens.len > 1 { entry.tokens[1].text } else { '' }
	match first.text.to_upper() {
		'\$ORIGIN' {
			if value == '' {
				p.syntax(first.line, 'The name after \$ORIGIN is missing.')
				return
			}
			p.origin = absolute(value, p.origin)
			if p.zone == unknown {
				p.zone = p.origin
			}
		}
		'\$TTL' {
			p.default_ttl = seconds(value) or {
				p.syntax(first.line, 'Write a time after \$TTL, such as 3600 or 1h.')
				return
			}
		}
		'\$INCLUDE', '\$GENERATE' {} // allowed, but what they bring in is not in this text
		else {
			p.syntax(first.line, '“${first.text}” is not an instruction. There are \$ORIGIN, \$TTL, \$INCLUDE and \$GENERATE.')
		}
	}
}

fn (mut p Parser) record(entry Entry) {
	line := entry.tokens[0].line
	mut rest := entry.tokens.clone()
	if entry.at_edge {
		p.owner = rest[0]
		p.owner_origin = p.origin
		rest = rest[1..].clone()
	}
	owner := p.owner or {
		p.syntax(line, 'The line begins with a space, so it belongs to the name above it, and there is none.')
		return
	}
	head := p.head(rest, entry) or { return }
	// A transfer from dig has no $ORIGIN: there the SOA record names the zone.
	if head.kind == 'SOA' && p.origin == unknown && owner.text.ends_with('.') {
		p.origin = absolute(owner.text, '')
		p.zone = p.origin
		p.owner_origin = p.origin
	}
	if ttl := head.ttl {
		p.last_ttl = ttl
	} else if ttl := p.default_ttl {
		p.last_ttl = ttl
	}
	if head.values.len == 0 {
		p.syntax(line, 'Nothing follows the record type ${head.kind}.')
		return
	}
	p.records << Record{
		name:         absolute(owner.text, p.owner_origin)
		kind:         head.kind
		ttl:          p.last_ttl
		line:         line
		values:       head.values
		owner:        owner
		origin:       p.origin
		owner_origin: p.owner_origin
		comment:      entry.comment
	}
}

// head finds the type, the lifetime and the values. TTL and class can come in either order.
fn (mut p Parser) head(tokens []Value, entry Entry) ?Head {
	mut ttl := ?i64(none)
	for i, token in tokens {
		word := token.text.to_upper()
		if word in types || (word.starts_with('TYPE') && is_number(word[4..])) {
			return Head{
				kind:   word
				ttl:    ttl
				values: tokens[i + 1..].clone()
			}
		}
		if word in classes {
			continue
		}
		time := seconds(token.text)
		if ttl == none && time != none {
			ttl = time
			continue
		}
		hint := if i == 0 && !entry.at_edge {
			' The line begins with a space: remove it if this is a name.'
		} else {
			''
		}
		p.syntax(token.line, '“${token.text}” is not a record type.${hint}')
		return none
	}
	p.syntax(entry.tokens.last().line, 'The record type is missing.')
	return none
}

// seconds reads a time such as 3600 or 1h30m.
fn seconds(text string) ?i64 {
	if is_number(text) && text.len <= 10 {
		return text.i64()
	}
	mut total := i64(0)
	mut number := ''
	for c in text.to_lower() {
		if c.is_digit() {
			number += c.ascii_str()
			continue
		}
		unit := match c {
			`s` { 1 }
			`m` { 60 }
			`h` { 3600 }
			`d` { 86400 }
			`w` { 604800 }
			else { 0 }
		}
		if unit == 0 || number == '' {
			return none
		}
		total += number.i64() * unit
		number = ''
	}
	return if number == '' && text != '' { total } else { none }
}
