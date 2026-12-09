package mox

// IdentityClientIDValid returns whether id can name an identity client: 1 to 64
// characters a-z, 0-9 and '-', so it is safe in config files, logs and tokens.
func IdentityClientIDValid(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
