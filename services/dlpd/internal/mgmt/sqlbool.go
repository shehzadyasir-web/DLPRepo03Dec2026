package mgmt

// asBool normalizes console_users flag columns across SQLite (0/1 integer) and PostgreSQL (boolean).
func asBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		return t != 0
	case int32:
		return t != 0
	case int:
		return t != 0
	case []byte:
		s := string(t)
		return s == "1" || s == "t" || s == "true"
	case string:
		return t == "1" || t == "t" || t == "true"
	default:
		return false
	}
}
