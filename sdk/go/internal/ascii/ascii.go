// Package ascii holds the SDK's byte-wise ASCII operations. Nothing here reads Unicode:
// a rule of the wire format that names ASCII must not widen with a Unicode table.
package ascii

// Lower returns s with the ASCII capital letters lowercased and every other byte kept.
func Lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Upper returns s with the ASCII small letters uppercased and every other byte kept.
func Upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// IsDigits reports whether s is one or more ASCII digits.
func IsDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
