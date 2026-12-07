package mgmt

import "strings"

func rebind(sql string, dialect string) string {
	if dialect != "postgres" {
		return sql
	}
	var b strings.Builder
	n := 1
	for _, ch := range sql {
		if ch == '?' {
			b.WriteString("$")
			b.WriteString(itoa(n))
			n++
		} else {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	var d [20]byte
	i := len(d)
	for n > 0 {
		i--
		d[i] = byte('0' + n%10)
		n /= 10
	}
	return string(d[i:])
}
