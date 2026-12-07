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
			for _, raw := range parts {
				u := unescapeAlt(raw)
				if seen[u] {
					return true
				}
				seen[u] = true
			}
		}
		i = j
	}
	return false
}
