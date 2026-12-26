module zonecheck

import os

const good_head = '\$ORIGIN example.com.
\$TTL 3600
@ IN SOA ns1.example.net. admin.example.com. 1 7200 3600 1209600 3600
@ IN NS ns1.example.net.
@ IN NS ns2.example.net.
'

fn zone_file(name string) string {
	return os.read_file(os.join_path(@VMODROOT, 'testdata', name)) or { panic(err) }
}

fn codes(found []Finding) []string {
	return found.map('${it.line} ${it.code}')
}

fn clean(lines string) {
	found := check(good_head + lines + '\n')
	assert found == [], lines
}

// Expects exactly one mistake, with these words in its sentence. Line 1 is the first of `lines`.
fn mistake(lines string, line int, code string, words string) {
	found := check(good_head + lines + '\n')
	assert codes(found) == ['${line + 5} ${code}'], lines
	assert found[0].message.contains(words), found[0].message
}

fn test_a_good_zone() {
	assert check(zone_file('good.zone')) == []
	assert check(zone_file('cpanel.zone')) == []
	zone := parse(zone_file('good.zone'))
	assert zone.findings == []
	assert zone.origin == 'example.com'
	assert zone.records.len == 19
	assert zone.records[..8].all(it.name == 'example.com')
	soa := zone.records[0]
	assert soa.kind == 'SOA'
	assert soa.ttl or { 0 } == 3600
	assert soa.line == 4
	assert soa.data() == ['ns1.example.net.', 'hostmaster.example.com.', '2026122301', '4h', '1h',
		'2w', '1h']
	assert soa.comment == '; serial'
	assert soa.values[2].line == 5
	assert zone.records.filter(it.kind == 'MX').map(it.target() or { '' }) == [
		'mail.example.com',
		'mail.example.net',
	]
	assert zone.records.filter(it.kind == 'SRV')[0].target() or { '' } == 'sip.example.net'
	assert zone.records.filter(it.kind == 'A')[0].target() or { 'none' } == 'none'
	note := zone.records.filter(it.name == 'note.example.com')[0]
	assert note.text() == 'a semicolon ; inside a textand a "second" piece'
}

fn test_each_mistake_of_a_bad_zone_on_its_line() {
	text := zone_file('mistakes.zone')
	mut expected := []string{}
	for i, line in text.split_into_lines() {
		if line.contains('; expect: ') {
			expected << line.all_after('; expect: ').split(', ').map('${i + 1} ${it}')
		}
	}
	assert expected.len == 23
	assert codes(check(text)) == expected
}

fn test_escapes() {
	assert parse('a. TXT "\\065\\.B"').records[0].text() == 'A.B'
	assert parse('a. TXT "\\217\\133\\216\\181\\216\\177"').records[0].text() == 'مصر'
}

fn test_lifetimes_and_classes_in_any_order() {
	text := '\$TTL 1h30m\na. A 192.0.2.1\nb. 2D IN A 192.0.2.1\nc. IN 60 A 192.0.2.1\nd. in a 192.0.2.1\n'
	assert parse(text).records.map(it.ttl or { -1 }) == [i64(5400), 172800, 60, 5400]
	last := 'a. A 192.0.2.1\nb. 60 A 192.0.2.1\nc. A 192.0.2.1'
	assert parse(last).records.map(it.ttl or { -1 }) == [i64(-1), 60, 60]
}

fn test_names_and_origins() {
	text := '\$ORIGIN example.com.\nwww A 192.0.2.1\n\$ORIGIN shop.example.com.\n  TXT x\n@ TXT y\n'
	assert parse(text).records.map(it.name) == ['www.example.com', 'www.example.com', 'shop.example.com']
	assert parse('example.com. 60 IN SOA a. b. 1 2 3 4 5\n').origin == 'example.com'
	two := '@ A 192.0.2.1\nwww A 192.0.2.1'
	assert parse(two, origin: 'Example.com.').records.map(it.name) == ['example.com', 'www.example.com']
	assert parse(two).records.map(it.name) == ['@', 'www.@']
	assert parse('\$ORIGIN a.example.\n\$ORIGIN b\n@ A 192.0.2.1').records[0].name == 'b.a.example'
}

fn test_windows_line_ends_and_a_byte_order_mark() {
	text := '\ufeff' + (good_head + 'mail IN A 192.0.2.1\n@ IN TXT "v=spf1 -all"\n').replace('\n', '\r\n')
	assert check(text) == []
	assert parse(text).records.last().text() == 'v=spf1 -all'
}

fn test_what_cannot_be_read() {
	mistake('www A 192.0.2.1 )', 1, 'syntax', 'closes nothing')
	mistake('www TXT (\n "one"', 1, 'syntax', 'never closed')
	mistake('www TXT "one\nmail A 192.0.2.1', 1, 'syntax', 'closing quotation mark')
	mistake('www IN ADRESS 192.0.2.1', 1, 'syntax', '“ADRESS” is not a record type.')
	mistake(' www IN A 192.0.2.1', 1, 'syntax', 'remove it if this is a name')
	mistake('www IN', 1, 'syntax', 'type is missing')
	mistake('www IN A', 1, 'syntax', 'Nothing follows')
	mistake('\$ORGIN example.com.', 1, 'syntax', '\$ORGIN')
	mistake('\$TTL soon', 1, 'syntax', '\$TTL')
	mistake('\$ORIGIN', 1, 'syntax', '\$ORIGIN')
	clean('www IN TYPE65280 \\# 4 0A000001\n\$INCLUDE other.zone\n\$GENERATE 1-5 host\$ A 192.0.2.\$')
	assert check('  A 192.0.2.1')[0].message.contains('there is none')
}

fn test_the_missing_dot() {
	mistake('@ MX 10 mail.example.com', 1, 'missing-dot', '“mail.example.com” as mail.example.com.example.com. End it with a dot: “mail.example.com.”')
	mistake('www CNAME Example.com', 1, 'missing-dot', 'example.com.example.com')
	mistake('www.example.com A 192.0.2.1\n A 192.0.2.2', 1, 'missing-dot', 'www.example.com.example.com')
	mistake('\$ORIGIN shop.example.com.\nwww CNAME www.example.com', 2, 'missing-dot', 'www.example.com.shop.example.com')
	clean('www CNAME myexample.com\nexample.com.au CNAME example.net.')
	assert check('@ A 192.0.2.1\nwww CNAME @') == []
	assert codes(check('www CNAME example.com', origin: 'example.com')) == ['1 missing-dot']
}

fn test_cname() {
	mistake('www CNAME example.net.\nwww TXT x\nwww A 192.0.2.1', 1, 'cname-not-alone', 'www.example.com has a CNAME and also TXT, A.')
	mistake('www CNAME example.net.\nwww CNAME example.org.', 2, 'cname-not-alone', 'on line 6 already')
	mistake('@ CNAME example.net.', 1, 'cname-not-alone', "zone's own name")
	clean('www CNAME example.net.\nwww RRSIG CNAME 13 3 60 20270101000000 20261201000000 1 example.com. AAAA')
	assert check('www CNAME example.net.\nwww A 192.0.2.1')[0].message.starts_with('www has a CNAME')
}

fn test_mx() {
	mistake('@ MX 10 192.0.2.1', 1, 'points-to-address', 'Give 192.0.2.1 a name with an A record')
	mistake('@ MX 10 2001:db8::1', 1, 'points-to-address', 'AAAA record')
	mistake('www CNAME 192.0.2.1', 1, 'points-to-address', 'Use an A record for 192.0.2.1.')
	mistake('@ MX mail.example.net.', 1, 'mx-incomplete', 'a number and a name')
	mistake('@ MX 10', 1, 'mx-incomplete', 'a number and a name')
	mistake('@ MX 10 mail\nmail CNAME host.example.net.', 1, 'mx-to-cname', 'Write “host.example.net.” here, or give mail.example.com its own A record.')
	assert check('@ MX 10 mail\nmail CNAME host')[0].message.contains('Write “host” here, or give mail its own')
	clean('@ MX 0 .')
}

fn test_duplicates() {
	mistake('www A 192.0.2.1\nWWW 3600 IN A 192.0.2.1', 2, 'duplicate', 'on line 6 already')
	mistake('@ MX 10 mail\n@ MX 10 mail.example.com.', 2, 'duplicate', 'The same MX record')
	mistake('@ TXT "v=spf1 -all"\n@ TXT "v=spf1 -all"', 2, 'duplicate', 'The same TXT record')
	clean('www TXT a\nwww TXT A\nwww A 192.0.2.1\nwww A 192.0.2.2')
	soa := 'example.com. 60 SOA ns1.example.net. admin.example.com. 1 2 3 4 5\n'
	assert check(soa + 'example.com. 60 NS ns1.example.net.\n' + soa) == []
}

fn test_text() {
	mistake('_dmarc TXT v=DMARC1; p=none', 1, 'txt-unquoted', 'DNS holds only “v=DMARC1”')
	mistake('@ TXT v=spf1 mx -all', 1, 'txt-unquoted', 'joined without spaces')
	mistake('@ TXT "${'x'.repeat(256)}"', 1, 'txt-too-long', 'this one has 256')
	mistake('@ TXT (\n"${'x'.repeat(255)}"\n"${'م'.repeat(128)}" )', 3, 'txt-too-long', 'this one has 256')
	clean('@ TXT "${'\\217'.repeat(255)}"')
	clean('@ TXT google-site-verification=abc ; from the console')
	mistake('متجر A 192.0.2.1', 1, 'not-ascii', 'the xn-- form of “متجر”')
}

fn includes(from int, to int) string {
	return []int{len: to - from + 1, init: from + index}.map('include:s${it}.example.net').join(' ')
}

fn test_spf() {
	mistake('@ TXT "v=spf1 mx -all"\n@ TXT "V=SPF1 a -all"', 2, 'two-spf', 'example.com has an SPF record on line 6 already')
	clean('@ TXT "v=spf1 mx -all"\nnews TXT "v=spf1 a -all"\n@ TXT "v=spf10"')
	clean('@ TXT "v=spf1 ${includes(1, 5)} " "${includes(6, 10)} -all"')
	mistake('@ TXT "v=spf1 mx ${includes(1, 5)} " "${includes(6, 10)} -all"', 1, 'spf-lookups', 'at least 11')
	mistake('@ TXT "v=spf1 a:x.example.net/24 ?mx//64 ptr exists:%{i}.example.net " "${includes(1, 7)} -all"', 1, 'spf-lookups', 'at least 11')
	// inside the zone
	inner := '_spf TXT "v=spf1 ${includes(1, 6)} ~all"'
	mistake('@ TXT "v=spf1 a mx exists:x.example.net include:_spf.example.com. include:o.example.net -all"\n${inner}', 1, 'spf-lookups', 'at least 11')
	mistake('@ TXT "v=spf1 a mx exists:x.example.net include:o.example.net redirect=_spf.example.com"\n${inner}', 1, 'spf-lookups', 'at least 11')
	// a circle
	clean('@ TXT "v=spf1 include:example.com -all"')
	clean('a TXT "v=spf1 include:b.example.com -all"\nb TXT "v=spf1 include:a.example.com -all"')
	wide := []int{len: 20, init: index + 1}.map('s${it} TXT "v=spf1 ${'include:s${it + 1}.example.com '.repeat(9)}-all"')
	assert check(good_head + wide.join('\n'))[0].message.contains('at least 100 ')
	// what is not read
	clean('@ TXT "v=spf1 ${includes(1, 6)} -all " "${includes(7, 12)}"')
	clean('@ TXT "v=spf1 ${includes(1, 5)} " "${includes(6, 10)} -all redirect=x.example.net"')
}

fn test_dmarc() {
	mistake('@ TXT "v=DMARC1; p=none"', 1, 'dmarc-place', 'at _dmarc.example.com, not at example.com.')
	mistake('dmarc TXT "v=DMARC1; p=none"', 1, 'dmarc-place', 'at _dmarc.example.com, not at dmarc.example.com.')
	assert check('@ TXT "v=DMARC1; p=none"')[0].message.contains('at _dmarc, not at @.')
	clean('example.org._report._dmarc TXT "v=DMARC1;"\n* TXT "v=DMARC1; p=reject"')
	mistake('_dmarc TXT "v=DMARC1; p=none"\n_dmarc TXT "v=DMARC1; p=reject"', 2, 'two-dmarc', 'has a DMARC record on line 6 already')
	clean('_dmarc TXT "v=DMARC1; p=reject; sp=none; np=Reject; adkim=s; fo=1:d:s; t=y; rua=mailto:a@example.com!10m,mailto:b@example.net;"')
	clean('_dmarc TXT "V = DMARC1;p=none"')
	for text, words in {
		'v=dmarc1; p=none':                                          'in exactly these letters'
		'p=none; v=DMARC1':                                          'Begin it with v=DMARC1'
		'v=DMARC1; p=block':                                         '“p=block” is not a policy'
		'v=DMARC1; p=none; P=reject':                                '“p” is there twice'
		'v=DMARC1; p=none; sp none':                                 '“sp none” has no value'
		'v=DMARC1; sp=none':                                         'The policy is missing'
		'v=DMARC1; p=none; rua=mailto:a@example.com, b@example.com': 'Write rua=mailto:b@example.com.'
		'v=DMARC1; p=none; ruf=':                                    'Write ruf=mailto:'
	} {
		mistake('_dmarc TXT "${text}"', 1, 'dmarc-syntax', words)
	}
}

fn test_no_cut_makes_it_fall() {
	odd := '\n\\ "\\\n( ) ;\n\$ORIGIN\n@\n@ TXT ""\n@ CAA 0\n@ SRV\n@ SOA\n_dmarc TXT ";;=;"\n_dmarc TXT "="\n_dmarc TXT ""\n.. A .\n@ MX 1 ..\n@ MX .\n@ IN SPF\n'
	text := zone_file('good.zone') + odd
	for place := 0; place < text.len; place += 3 {
		check(text[..place])
		check(text[place..])
	}
}
