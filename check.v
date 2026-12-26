module zonecheck

// DNSSEC records may stand beside a CNAME (RFC 4034).
const beside_cname = ['CNAME', 'RRSIG', 'NSEC', 'NSEC3', 'KEY', 'SIG']
const txt_limit = 255

struct Checker {
	zone Zone
mut:
	by_name map[string][]Record
	found   []Finding
}

// check finds the mistakes that break sites and mail, in the order of the lines. The list is
// empty when nothing is wrong.
pub fn check(text string, options Options) []Finding {
	zone := parse(text, options)
	mut c := Checker{
		zone:  zone
		found: zone.findings.clone()
	}
	mut texts := []Record{}
	for record in zone.records {
		c.by_name[record.name] << record
	}
	for record in zone.records {
		c.names(record)
		if record.kind == 'MX' {
			c.mx(record)
		} else if record.kind == 'TXT' && c.is_whole(record) {
			texts << record
		}
	}
	for name, records in c.by_name {
		c.cname(name, records)
	}
	c.spf(texts.filter(is_spf(it.text())))
	c.dmarc(texts)
	c.duplicates()
	c.found.sort_with_compare(fn (a &Finding, b &Finding) int {
		if a.line != b.line {
			return a.line - b.line
		}
		first, second := a.code + a.message, b.code + b.message
		return if first < second {
			-1
		} else if first > second {
			1
		} else {
			0
		}
	})
	return c.found
}

fn (mut c Checker) add(line int, code string, message string) {
	finding := Finding{line, code, message}
	if finding !in c.found {
		c.found << finding
	}
}

// shown returns a name for a message: without the `@` of a zone whose name nobody said.
fn shown(name string) string {
	return name.trim_string_right('.@')
}

// written returns a name as it can stand in the file.
fn written(name string) string {
	return if name.ends_with('@') { shown(name) } else { '${name}.' }
}

fn (mut c Checker) names(record Record) {
	c.name(record.owner, record.owner_origin)
	for place in names[record.kind] {
		value := record.values[place] or { continue }
		kind := address_kind(value.text)
		if kind == '' {
			c.name(value, record.origin)
			continue
		}
		advice := if record.kind.ends_with('NAME') {
			'Use an ${kind} record for ${value.text}.'
		} else {
			'Give ${value.text} a name with an ${kind} record, and write that name here.'
		}
		c.add(value.line, 'points-to-address', '${record.kind} points to a name, not to an address. ${advice}')
	}
}

// address_kind returns the type of record that holds this address, or an empty text when it is none.
fn address_kind(text string) string {
	parts := text.trim_string_right('.').split('.')
	if parts.len == 4 && parts.all(it.len < 4 && is_number(it)) {
		return 'A'
	}
	if text.contains(':') && text.bytes().all(it.is_hex_digit() || it in [`:`, `.`]) {
		return 'AAAA'
	}
	return ''
}

fn (mut c Checker) name(value Value, origin string) {
	text := value.text
	if !text.is_ascii() {
		c.add(value.line, 'not-ascii', 'DNS holds ASCII only. Write the xn-- form of “${text}”.')
		return
	}
	small := '.${text.to_lower()}'
	if text == unknown || text.ends_with('.')
		|| (!small.ends_with('.${origin}') && !small.ends_with('.${c.zone.origin}')) {
		return
	}
	c.add(value.line, 'missing-dot', 'DNS reads “${text}” as ${absolute(text, origin)}. End it with a dot: “${text}.”')
}

fn (mut c Checker) mx(record Record) {
	if record.values.len < 2 || !is_number(record.values[0].text) {
		c.add(record.line, 'mx-incomplete', 'An MX record needs a number and a name, like “10 mail.example.com.”')
		return
	}
	server := record.target() or { return }
	for other in c.by_name[server].filter(it.kind == 'CNAME') {
		target := other.target() or { continue }
		c.add(record.line, 'mx-to-cname', '${shown(server)} is a CNAME, and an MX record must not point to one. Write “${written(target)}” here, or give ${shown(server)} its own A record.')
		break
	}
}

fn (mut c Checker) cname(name string, records []Record) {
	cnames := records.filter(it.kind == 'CNAME')
	if cnames.len == 0 {
		return
	}
	first := cnames[0]
	for record in cnames[1..].filter(it.target() or { '' } != first.target() or { '' }) {
		c.add(record.line, 'cname-not-alone', '${shown(name)} has a CNAME on line ${first.line} already, and only one is allowed. Remove one of them.')
	}
	mut others := []string{}
	for record in records {
		if record.kind !in beside_cname && record.kind !in others {
			others << record.kind
		}
	}
	if 'SOA' in others {
		c.add(first.line, 'cname-not-alone', "${shown(name)} is the zone's own name, which has SOA and NS records and cannot have a CNAME. Use A and AAAA records, or the ALIAS type if your provider has it.")
	} else if others.len > 0 {
		c.add(first.line, 'cname-not-alone', '${shown(name)} has a CNAME and also ${others.join(', ')}. A CNAME stands alone: keep it or the others.')
	}
}

// is_whole reports a TXT record that DNS will not hold as it was meant, and returns true when
// there is nothing to report.
fn (mut c Checker) is_whole(record Record) bool {
	loose := record.values.any(!it.quoted)
	if loose && is_cut(record.comment) {
		c.add(record.line, 'txt-unquoted', 'The semicolon starts a comment, so DNS holds only “${record.data().join(' ')}”. Put the whole text in quotation marks.')
		return false
	}
	if loose && record.values.len > 1 {
		c.add(record.line, 'txt-unquoted', 'Without quotation marks the words are joined without spaces. Put the whole text in quotation marks.')
		return false
	}
	long := record.values.filter(it.plain().len > txt_limit)
	for value in long {
		c.add(value.line, 'txt-too-long', 'One quoted string holds ${txt_limit} bytes, and this one has ${value.plain().len}. Split it into several, each in its own quotation marks.')
	}
	return long.len == 0
}

// is_cut recognises a semicolon that was meant as text: `; p=none`.
fn is_cut(comment string) bool {
	if !comment.contains('=') {
		return false
	}
	word := comment.all_before('=').trim_left(';').trim_space()
	return word != '' && word.bytes().all(it.is_alnum() || it in [`_`, `-`])
}

fn (mut c Checker) spf(records []Record) {
	c.only_one(records, 'two-spf', 'an SPF', 'Merge them into one.')
	mut texts := map[string]string{}
	for record in records {
		texts[record.name] = record.text()
	}
	for record in records {
		count := lookups(record.text(), texts, [record.name], 0)
		if count > most_lookups {
			c.add(record.line, 'spf-lookups', 'This SPF record needs at least ${count} DNS lookups, and receivers reject it after ${most_lookups}. Remove an include, or write the addresses behind it.')
		}
	}
}

fn (mut c Checker) dmarc(texts []Record) {
	c.only_one(texts.filter(it.name.starts_with('_dmarc.') && is_dmarc(it.text())), 'two-dmarc',
		'a DMARC', 'Remove one of them.')
	for record in texts {
		if record.name.starts_with('_dmarc.') {
			for message in dmarc_faults(record.text()) {
				c.add(record.line, 'dmarc-syntax', message)
			}
			continue
		}
		// `example.net._report._dmarc` allows reports about example.net, and a wildcard answers for _dmarc too
		if !is_dmarc(record.text()) || record.name.contains('._report._dmarc.')
			|| record.name.starts_with('*.') {
			continue
		}
		place := shown('_dmarc.' + record.name.trim_string_left('dmarc.'))
		c.add(record.line, 'dmarc-place', 'Receivers look for DMARC at ${place}, not at ${shown(record.name)}. Move the record there.')
	}
}

fn (mut c Checker) only_one(records []Record, code string, kind string, advice string) {
	mut first := map[string]Record{}
	mut texts := map[string][]string{}
	for record in records {
		text := record.text()
		if record.name !in first {
			first[record.name] = record
		} else if text !in texts[record.name] {
			c.add(record.line, code, '${shown(record.name)} has ${kind} record on line ${first[record.name].line} already, and receivers use neither when there are two. ${advice}')
		}
		texts[record.name] << text
	}
}

fn (mut c Checker) duplicates() {
	mut seen := map[string]int{}
	for record in c.zone.records {
		if record.kind == 'SOA' {
			continue // a zone transfer begins and ends with it
		}
		key := '${record.name}\n${record.kind}\n${content(record)}'
		if key in seen {
			c.add(record.line, 'duplicate', 'The same ${record.kind} record is on line ${seen[key]} already. Remove one of them.')
		} else {
			seen[key] = record.line
		}
	}
}

// content returns the data in a form that is equal when the records are.
fn content(record Record) string {
	mut parts := []string{}
	for place, value in record.values {
		parts << if record.kind == 'TXT' {
			value.plain()
		} else if place in names[record.kind] {
			absolute(value.text, record.origin)
		} else {
			value.text.to_lower()
		}
	}
	return parts.join('\n')
}
