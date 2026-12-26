module zonecheck

const most_lookups = 10
// Enough to say how bad it is, and an end for a zone made to run in circles.
const stop_counting = 100
const policies = ['none', 'quarantine', 'reject']

fn is_spf(text string) bool {
	small := text.to_lower()
	return small == 'v=spf1' || small.starts_with('v=spf1 ')
}

// lookups counts the DNS questions that an SPF record asks at least (RFC 7208). An include
// that is in the same zone is followed, any other counts as one. `texts` holds the SPF records
// of the zone by name, and `seen` the names on the way here, so that a circle ends.
fn lookups(text string, texts map[string]string, seen []string, so_far int) int {
	mut total := so_far
	for target in asking(text) {
		if total >= stop_counting {
			return total
		}
		total++
		if target in texts && target !in seen {
			mut path := seen.clone()
			path << target
			total = lookups(texts[target], texts, path, total)
		}
	}
	return total
}

// asking returns for each term that asks DNS the name that it includes, or an empty text.
// Nothing after `all` is read, and `redirect` counts only where there is no `all`.
fn asking(text string) []string {
	mut terms := text.to_lower().fields()#[1..].map(it.trim_left('+-~?'))
	all := terms.index('all')
	if all >= 0 {
		terms = terms[..all].filter(!it.starts_with('redirect='))
	}
	mut found := []string{}
	for term in terms {
		if term.starts_with('include:') || term.starts_with('redirect=') {
			found << term[term.index_any(':=') + 1..].trim_right('.')
		} else if term.all_before(':').all_before('/') in ['a', 'mx', 'ptr', 'exists'] {
			found << ''
		}
	}
	return found
}

fn is_dmarc(text string) bool {
	name, value := text.to_lower().split_once('=') or { return false }
	version := value.trim_space()
	return name.trim_space() == 'v' && version.starts_with('dmarc1')
		&& (version.len == 6 || !version[6].is_alnum())
}

// dmarc_faults says what is wrong with the text of a DMARC record (RFC 9989).
fn dmarc_faults(text string) []string {
	mut found := []string{}
	mut seen := []string{}
	for i, tag in text.split(';').map(it.trim_space()).filter(it != '') {
		before, after := tag.split_once('=') or { tag, '' }
		name, value := before.trim_space(), after.trim_space()
		small := name.to_lower()
		if i == 0 && (small != 'v' || value != 'DMARC1') {
			break
		}
		if small in seen {
			found << '“${small}” is there twice. Keep one.'
		}
		seen << small
		if !tag.contains('=') {
			found << '“${tag}” has no value. Write it as tag=value, with a semicolon before and after.'
		} else if small in ['p', 'sp', 'np'] && value.to_lower() !in policies {
			found << '“${name}=${value}” is not a policy. Write none, quarantine or reject.'
		} else if small in ['rua', 'ruf'] {
			for address in value.split(',').map(it.trim_space()) {
				if address.contains(':') {
					continue
				}
				example := if address == '' { 'dmarc@example.com' } else { address }
				found << 'Reports go to an address with mailto: in front. Write ${name}=mailto:${example}.'
				break
			}
		}
	}
	if seen.len == 0 {
		return ['Receivers ignore this record. Begin it with v=DMARC1, in exactly these letters.']
	}
	if 'p' !in seen {
		found << 'The policy is missing. Add p=none, p=quarantine or p=reject after v=DMARC1.'
	}
	return found
}
