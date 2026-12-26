// Package zonecheck reads a DNS zone file (RFC 1035, section 5) and says what is wrong with it.
//
// It asks no server, not even DNS: everything is found in the text alone.
module zonecheck

// Finding is one mistake.
pub struct Finding {
pub:
	line    int    // in the file, counted from 1
	code    string // such as `missing-dot`, the README lists all of them
	message string // what is wrong and what to change
}

// str returns the finding as one line of text.
pub fn (f Finding) str() string {
	return 'line ${f.line}: ${f.code}: ${f.message}'
}

// Value is one value of a record as it stands in the file.
pub struct Value {
pub:
	text   string // without the quotation marks around it
	line   int
	quoted bool
}

// Record is one record of a zone.
pub struct Record {
pub:
	name         string  // the full name in small letters, without the dot at the end
	kind         string  // the type, such as `MX`
	ttl          ?i64    // in seconds, none when the file does not say it
	line         int     // where the record begins
	values       []Value // what follows the type
	owner        Value   // the name as it stands in the file, which can be on a line above
	origin       string  // what the names in the values belong to
	owner_origin string  // what the owner belongs to: $ORIGIN can come between the two
	comment      string  // the first comment inside or after the record
}

// Zone is what was read from a file.
pub struct Zone {
pub:
	origin   string // the zone's name, or `@` when neither the file nor the caller says it
	records  []Record
	findings []Finding // the places that could not be read, all with the code `syntax`
}

// Options are the optional arguments of `check` and `parse`.
@[params]
pub struct Options {
pub:
	origin string // the zone's name, for a file that does not say it
}

// The places of a record's values that hold names.
const names = {
	'CNAME': [0]
	'DNAME': [0]
	'ALIAS': [0]
	'ANAME': [0]
	'NS':    [0]
	'PTR':   [0]
	'MX':    [1]
	'SRV':   [3]
	'SOA':   [0, 1]
}

// Stands for the zone's name when the text does not say it.
const unknown = '@'

// data returns the values as they stand in the file, without quotation marks.
pub fn (r Record) data() []string {
	return r.values.map(it.text)
}

// text returns the text of a TXT record as DNS joins it.
pub fn (r Record) text() string {
	return r.values.map(it.plain()).join('')
}

// target returns the full name that a CNAME, MX, NS, SRV, PTR or SOA record points to.
pub fn (r Record) target() ?string {
	places := names[r.kind] or { return none }
	value := r.values[places[0]] or { return none }
	return absolute(value.text, r.origin)
}

// plain returns the bytes that DNS holds: `\.` in the file is a dot, and `\065` is an A.
pub fn (v Value) plain() string {
	mut out := []u8{cap: v.text.len}
	mut i := 0
	for i < v.text.len {
		if v.text[i] != `\\` || i + 1 == v.text.len {
			out << v.text[i]
			i++
		} else if i + 3 < v.text.len && is_number(v.text[i + 1..i + 4]) {
			out << u8(v.text[i + 1..i + 4].int() & 255)
			i += 4
		} else {
			out << v.text[i + 1]
			i += 2
		}
	}
	return out.bytestr()
}

// absolute returns a name as DNS reads it, in small letters and without the dot at the end.
fn absolute(name string, origin string) string {
	if name == '@' {
		return origin
	}
	if name.ends_with('.') && !name.ends_with('\\.') {
		return name[..name.len - 1].to_lower()
	}
	full := if origin == '' { name } else { '${name}.${origin}' }
	return full.to_lower()
}

fn is_number(text string) bool {
	return text != '' && text.bytes().all(it.is_digit())
}
