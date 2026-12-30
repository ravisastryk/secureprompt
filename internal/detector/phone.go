package detector

import (
	"regexp"
	"strings"
)

// phoneCandidate matches country code + 3-3-4 digits with optional separators.
// Go regexps have no lookaround, so phoneMatcher applies the context checks.
var phoneCandidate = regexp.MustCompile(`\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}`)

// phoneFormatted matches candidates that are written like a phone number: an
// area code set off on both sides and a separate four-digit line number.
var phoneFormatted = regexp.MustCompile(`^\d{1,3}(?:[-.\s]?\(\d{3}\)[-.\s]?|[-.\s]\d{3}[-.\s])\d{3}[-.\s]\d{4}$`)

// phoneContext matches text that introduces a phone number.
var phoneContext = regexp.MustCompile(`(?i)(?:phone|mobile|whatsapp|(?:\b|_)(?:tel|cell|fax|call|text|sms|dial|reach)(?:\b|_))[^\d]{0,24}$`)

// accountContext matches text that labels the number right after it as an
// account identifier: "account number is", "acct #", `"account_number": "`.
var accountContext = regexp.MustCompile(`(?i)(?:\baccount|\bacct|_account|_acct|\ba/c|\biban|\brouting)s?\.?[\s_-]*(?:number|num|no|nr|id)?\.?(?:\s+(?:is|was|ending\s+in))?[\s"'\\:=#-]*$`)

// contextWindow is how many bytes before a candidate the context checks see.
const contextWindow = 48

// PhoneNumber matches phone numbers.
var PhoneNumber Matcher = phoneMatcher{}

type phoneMatcher struct{}

// FindStringIndex returns the byte range of the first phone number in content,
// or nil. Account numbers are digit runs of the same length, so a candidate
// counts as a phone number only with positive evidence: a leading +,
// phone-style grouping, or a preceding word such as "phone" or "call".
func (phoneMatcher) FindStringIndex(content string) []int {
	for pos := 0; pos < len(content); {
		m := phoneCandidate.FindStringIndex(content[pos:])
		if m == nil {
			return nil
		}
		start, end := pos+m[0], pos+m[1]
		if isPhoneNumber(content, start, end) {
			return []int{start, end}
		}
		// Resume after the rejected candidate's first run of digits, so a real
		// number that overlaps its tail is still considered.
		pos = start + 1
		for pos < len(content) && isDigit(content[pos]) {
			pos++
		}
	}
	return nil
}

func isPhoneNumber(content string, start, end int) bool {
	if partOfLongerNumber(content, start, end) {
		return false
	}
	candidate := content[start:end]
	if candidate[0] == '+' {
		return true
	}
	before := content[max(0, start-contextWindow):start]
	if accountContext.MatchString(before) {
		return false
	}
	return phoneFormatted.MatchString(candidate) || phoneContext.MatchString(before)
}

// partOfLongerNumber reports whether the digits continue past either end of
// the candidate, directly or across a "-" or ".".
func partOfLongerNumber(content string, start, end int) bool {
	before, after := content[:start], content[end:]
	if after != "" && (isDigit(after[0]) || (len(after) > 1 && isJoiner(after[0]) && isDigit(after[1]))) {
		return true
	}
	if before == "" {
		return false
	}
	last := before[len(before)-1]
	return isDigit(last) || (len(before) > 1 && isJoiner(last) && isDigit(before[len(before)-2]))
}

func isDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isJoiner(b byte) bool { return strings.IndexByte("-.", b) >= 0 }
