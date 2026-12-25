// Package egress inspects responses for secrets, stack traces, Vietnamese
// PII, canary records and abnormal volume (§7). Findings never contain the
// matched values, only counts and a salted sample hash.
package egress

import (
	"bytes"
	"regexp"
	"strconv"
)

type match struct{ start, end int }

type Detector struct {
	ID   string
	Type string // secret | stack_trace | pii | canary_echo | volume
	Scan func(b []byte) []match
}

func reMatches(res ...*regexp.Regexp) func([]byte) []match {
	return func(b []byte) []match {
		var out []match
		for _, re := range res {
			for _, ix := range re.FindAllIndex(b, 64) {
				out = append(out, match{ix[0], ix[1]})
			}
		}
		return out
	}
}

var (
	reSecret = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)aws_secret_access_key["'\s:=]+[A-Za-z0-9/+=]{40}`),
		regexp.MustCompile(`"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"`),
		regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@"']+:[^\s@"']+@[^\s"']+`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`(?i)\b(?:db_)?pass(?:word|wd)?\s*[=:]\s*["']?[^\s"'<>&,;]{6,}`),
	}
	reJWT   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	reStack = []*regexp.Regexp{
		regexp.MustCompile(`Traceback \(most recent call last\)`),
		regexp.MustCompile(`(?m)^\s+at [\w$.<>]+\([\w$]+\.java:\d+\)`),
		regexp.MustCompile(`Exception in thread "`),
		regexp.MustCompile(`(?m)^\s+at .+\((?:/|[A-Za-z]:\\|node:)[^)]*:\d+:\d+\)`),
		regexp.MustCompile(`(?i)(?:Fatal error|Parse error|Warning)</b>?:.+ on line <b>?\d+`),
		regexp.MustCompile(`SQLSTATE\[\w+\]`),
		regexp.MustCompile(`(?i)syntax error at or near "`),
		regexp.MustCompile(`You have an error in your SQL syntax`),
		regexp.MustCompile(`\bORA-\d{5}\b`),
		regexp.MustCompile(`goroutine \d+ \[running\]`),
		regexp.MustCompile(`(?m)^panic: `),
		regexp.MustCompile(`System\.(?:NullReference|InvalidOperation|Data\.SqlClient)\w*Exception`),
		regexp.MustCompile(`(?i)Whitelabel Error Page`),
	}
	rePhone = regexp.MustCompile(`(?:\+84|\b84|\b0)(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9[0-9])\d{7}\b`)
	reEmail = regexp.MustCompile(`\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b`)
	re12    = regexp.MustCompile(`\b\d{12}\b`)
	re9     = regexp.MustCompile(`(?i)(?:cmnd|chứng minh|id_card|idcard)[^0-9]{0,20}(\d{9})\b`)
	reMST   = regexp.MustCompile(`(?i)(?:mst|mã số thuế|tax_?code|tax_?id)[^0-9]{0,20}(\d{10}(?:-\d{3})?)\b`)
)

// VN province codes valid as the first 3 digits of a 12-digit CCCD.
var provinceCodes = map[string]bool{}

func init() {
	for _, c := range []int{1, 2, 4, 6, 8, 10, 11, 12, 14, 15, 17, 19, 20, 22, 24, 25, 26, 27, 30, 31, 33, 34, 35, 36, 37, 38, 40, 42, 44, 45, 46, 48, 49, 51, 52, 54, 56, 58, 60, 62, 64, 66, 67, 68, 70, 72, 74, 75, 77, 79, 80, 82, 83, 84, 86, 87, 89, 91, 92, 93, 94, 95, 96} {
		s := strconv.Itoa(c)
		for len(s) < 3 {
			s = "0" + s
		}
		provinceCodes[s] = true
	}
}

// ValidCCCD checks province code and the century/gender digit vs birth year.
func ValidCCCD(s string) bool {
	if len(s) != 12 || !provinceCodes[s[:3]] {
		return false
	}
	g := s[3] - '0' // 0/1: 1900s, 2/3: 2000s, 4/5: 2100s ...
	if g > 9 {
		return false
	}
	century := 1900 + int(g/2)*100
	yy, _ := strconv.Atoi(s[4:6])
	year := century + yy
	return year >= 1900 && year <= 2026
}

func cccdScan(b []byte) []match {
	var out []match
	for _, ix := range re12.FindAllIndex(b, 128) {
		if ValidCCCD(string(b[ix[0]:ix[1]])) {
			out = append(out, match{ix[0], ix[1]})
		}
	}
	return out
}

func groupScan(re *regexp.Regexp) func([]byte) []match {
	return func(b []byte) []match {
		var out []match
		for _, ix := range re.FindAllSubmatchIndex(b, 64) {
			if len(ix) >= 4 {
				out = append(out, match{ix[2], ix[3]})
			}
		}
		return out
	}
}

func piiScan(b []byte) []match {
	var out []match
	out = append(out, cccdScan(b)...)
	out = append(out, groupScan(re9)(b)...)
	out = append(out, groupScan(reMST)(b)...)
	out = append(out, reMatches(rePhone)(b)...)
	out = append(out, reMatches(reEmail)(b)...)
	return out
}

// Builtin detectors by id.
var Builtin = map[string]Detector{
	"EGR-SECRET":     {ID: "EGR-SECRET", Type: "secret", Scan: reMatches(reSecret...)},
	"EGR-SECRET-JWT": {ID: "EGR-SECRET-JWT", Type: "secret", Scan: reMatches(reJWT)},
	"EGR-STACK":      {ID: "EGR-STACK", Type: "stack_trace", Scan: reMatches(reStack...)},
	"EGR-PII-VN":     {ID: "EGR-PII-VN", Type: "pii", Scan: piiScan},
}

func canaryScan(markers [][]byte) func([]byte) []match {
	return func(b []byte) []match {
		var out []match
		for _, m := range markers {
			if len(m) == 0 {
				continue
			}
			off := 0
			for {
				i := bytes.Index(b[off:], m)
				if i < 0 {
					break
				}
				out = append(out, match{off + i, off + i + len(m)})
				off += i + len(m)
			}
		}
		return out
	}
}
