package main

import (
	"fmt"
	"regexp"
	"strings"
)

var nestedQuantRe = regexp.MustCompile(`(\([^)]*[+*][^)]*\)[+*{]|\([^)]+\)\{[0-9,]{4,})`)

// ValidateCustomPattern rejects patterns that are unsafe on the Python server or overly broad.
// Go's regexp engine is linear-time; this mirrors dlp/safe_regex structural guards.
func ValidateCustomPattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" || len(p) > 500 {
		return fmt.Errorf("pattern length invalid")
	}
	if duplicateAlternation(p) {
		return fmt.Errorf("alternation branches must be distinct")
	}
	if nestedQuantRe.MatchString(p) {
		return fmt.Errorf("nested quantifiers not allowed")
	}
	if _, err := regexp.Compile(p); err != nil {
		return err
	}
	return nil
}

func unescapeAlt(part string) string {
	re := regexp.MustCompile(`\\(.)`)
	return strings.TrimSpace(re.ReplaceAllString(part, "$1"))
}

func branchOverlap(a, b string) bool {
	if a == b {
		return true
	}
	short, long := a, b
	if len(short) > len(long) {
		short, long = long, short
	}
	if len(short) >= len(long) || !strings.HasPrefix(long, short) {
		return false
	}
	suffix := long[len(short):]
	if suffix == short {
		return true
	}
	if len(short) != 1 || suffix == "" {
		return false
	}
	c := short[0]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] != c {
			return false
		}
	}
	return true
}

func duplicateAlternation(pattern string) bool {
	i := 0
	n := len(pattern)
	for i < n {
		if pattern[i] == '\\' {
			i += 2
			continue
		}
		if pattern[i] != '(' {
			i++
			continue
		}
		depth, start := 1, i+1
		j := i + 1
		for j < n && depth > 0 {
			if pattern[j] == '\\' {
				j += 2
				continue
			}
			if pattern[j] == '(' {
				depth++
			} else if pattern[j] == ')' {
				depth--
			}
			j++
		}
		if depth != 0 {
			break
		}
		inner := pattern[start : j-1]
		if strings.Contains(inner, "|") {
			parts := strings.Split(inner, "|")
			seen := map[string]bool{}
			for i, raw := range parts {
				u := unescapeAlt(raw)
				if seen[u] {
					return true
				}
				seen[u] = true
				for j := i + 1; j < len(parts); j++ {
					if branchOverlap(u, unescapeAlt(parts[j])) {
						return true
					}
				}
			}
		}
		i = j
	}
	return false
}
