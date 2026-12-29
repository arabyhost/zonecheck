# zonecheck

Reads a DNS zone file and says what is wrong with it: the line, a short code, and a sentence that
says what to change. It uses the standard library only, and it asks no server, not even DNS.

The DNS modules in the V registry ask name servers. This one reads the text of a zone file before
it is live, and looks for the mistakes that break sites and mail.

## Install

```sh
v install arabyhost.zonecheck
```

## Use

Take this `example.zone`:

```
$ORIGIN example.com.
$TTL 1h

@       IN  SOA   ns1.example.net. hostmaster.example.com. 42 2h 1h 2w 1h
        IN  NS    ns1.example.net.
        IN  NS    ns2.example.net.

@       IN  A     203.0.113.10
@       IN  MX    10 mail.example.com
@       IN  TXT   "v=spf1 mx include:_spf.example.net ~all"
@       IN  TXT   "v=spf1 include:newsletter.example.org ~all"
_dmarc  IN  TXT   v=DMARC1; p=quarantine

mail    IN  A     203.0.113.11
www     IN  CNAME shops.example.net.
www     IN  A     203.0.113.10
```

```v
import os
import arabyhost.zonecheck

fn main() {
	text := os.read_file('example.zone')!
	for finding in zonecheck.check(text) {
		println(finding)
	}
}
```

```
line 9: missing-dot: DNS reads “mail.example.com” as mail.example.com.example.com. End it with a dot: “mail.example.com.”
line 11: two-spf: example.com has an SPF record on line 10 already, and receivers use neither when there are two. Merge them into one.
line 12: txt-unquoted: The semicolon starts a comment, so DNS holds only “v=DMARC1”. Put the whole text in quotation marks.
line 15: cname-not-alone: www.example.com has a CNAME and also A. A CNAME stands alone: keep it or the others.
```

A finding has the fields `line`, `code` and `message`. When a file says the zone's name nowhere,
give it: `zonecheck.check(text, origin: 'example.com')`.

`parse` gives the records without checking them, with full names and the lifetime in seconds:

```v
import arabyhost.zonecheck

fn main() {
	zone := zonecheck.parse('www 1h30m IN CNAME @', origin: 'example.com')
	record := zone.records[0]
	println('${record.name} ${record.kind} ${record.ttl or { 0 }} ${record.target() or { '' }}')
}
```

```
www.example.com CNAME 5400 example.com
```

## What it finds

| Code | The mistake |
|---|---|
| `syntax` | an open bracket or quotation mark, a type or instruction that does not exist, a value that is missing |
| `missing-dot` | a name that ends in the zone's name without a dot, so DNS adds the zone once more |
| `not-ascii` | an Arabic or other international name that is not in its `xn--` form |
| `cname-not-alone` | a CNAME beside other records, a second CNAME, or one on the zone's own name |
| `points-to-address` | an MX, CNAME, NS or SRV record with an address where a name belongs |
| `mx-incomplete` | an MX record without its number or its name |
| `mx-to-cname` | an MX record that points to a CNAME |
| `txt-unquoted` | a semicolon or spaces in a text without quotation marks |
| `txt-too-long` | one quoted string over 255 bytes |
| `two-spf` | two SPF records for one name |
| `spf-lookups` | SPF that needs more than 10 DNS lookups |
| `dmarc-place` | a DMARC record that is not at `_dmarc` |
| `dmarc-syntax` | a DMARC record that receivers ignore or read differently |
| `two-dmarc` | two DMARC records for one name |
| `duplicate` | the same record twice |

It reads `$ORIGIN`, `$TTL`, names that are left out, brackets over several lines, comments,
escapes and times such as `1h30m`. `$INCLUDE` and `$GENERATE` are passed over: what they bring in
is not in the text.

The lookups of an SPF record are counted from the zone itself. An `include` of a name in the same
zone is followed, and one of another domain counts as one, because only the live DNS knows what is
behind it.

To check a zone without V, paste it into the
[zone file checker](https://arabyhost.com/en/tools/zone-file-checker/) in the browser, which also
reads DKIM keys.

## Tests

`v test .` runs them, and so does every push. A wrong alarm is a bug: please open an issue with
the line that caused it.

Made by [ArabyHost](https://arabyhost.com/en/), a web host in Cairo. The code was written with the
help of Claude, an AI model, and is tested as described above. MIT licence.

## بالعربية

وحدة V تقرأ نص ملف منطقة DNS وتجد أخطاءه قبل نشره، سطرًا سطرًا، مع جملة تقول كيف تصلحه. من [عربي هوست](https://arabyhost.com/domain-registration/)، لحجز الدومينات والاستضافة في مصر والعالم العربي.
