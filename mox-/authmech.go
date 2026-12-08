package mox

import (
	"strings"
)

// AuthMechRefused returns whether a SASL mechanism must be neither offered nor
// accepted because the config allows only plain text passwords (PLAIN, LOGIN),
// see config.Static.AuthPlainOnly.
func AuthMechRefused(mech string) bool {
	if !Conf.Static.AuthPlainOnly {
		return false
	}
	mech = strings.ToUpper(mech)
	return mech == "CRAM-MD5" || strings.HasPrefix(mech, "SCRAM-")
}
