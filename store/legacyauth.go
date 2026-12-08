package store

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// errLegacyRejected means the old server answered the login with NO or BAD: the
// credentials are wrong there too.
var errLegacyRejected = errors.New("legacy server rejected credentials")

// legacyIMAPLogin checks username and password against the IMAP server of the
// mail server this one replaced, with a LOGIN command over plain IMAP. It returns
// nil if the server accepted the login, errLegacyRejected if it refused it, and
// another error if the server could not be asked. The password is never part of
// a returned error.
func legacyIMAPLogin(address string, timeout time.Duration, username, password string) (rerr error) {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return fmt.Errorf("connecting to legacy imap server: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("setting deadline: %w", err)
	}

	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)

	greeting, err := legacyReadLine(br)
	if err != nil {
		return fmt.Errorf("reading greeting: %w", err)
	}
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		return fmt.Errorf("unexpected greeting from legacy imap server: %q", greeting)
	}

	if strings.ContainsRune(username, 0) || strings.ContainsRune(password, 0) {
		// IMAP strings cannot hold NUL, so no account on the old server can have it.
		return errLegacyRejected
	}
	// Usernames and passwords may contain any character. Anything that does not fit
	// in a quoted string (non-ASCII, CR, LF) is sent as a synchronizing literal, which
	// every IMAP server supports.
	user, userLit := legacyAstring(username)
	pass, passLit := legacyAstring(password)

	write := func(s string) error {
		if _, err := bw.WriteString(s); err != nil {
			return err
		}
		return bw.Flush()
	}

	// sendLiteral writes the pending command text with the literal's size, waits for
	// the server's go-ahead, and then sends the literal itself.
	sendLiteral := func(prefix, lit string) error {
		if err := write(prefix + "{" + strconv.Itoa(len(lit)) + "}\r\n"); err != nil {
			return fmt.Errorf("writing login command: %w", err)
		}
		for {
			line, err := legacyReadLine(br)
			if err != nil {
				return fmt.Errorf("reading literal continuation: %w", err)
			}
			if strings.HasPrefix(line, "+") {
				break
			}
			if strings.HasPrefix(line, "a1 ") {
				return fmt.Errorf("legacy imap server refused literal")
			}
			// Untagged data, skip.
		}
		if _, err := bw.WriteString(lit); err != nil {
			return fmt.Errorf("writing literal: %w", err)
		}
		return nil
	}

	cmd := "a1 LOGIN "
	if userLit {
		if err := sendLiteral(cmd, user); err != nil {
			return err
		}
		cmd = " "
	} else {
		cmd += user + " "
	}
	if passLit {
		if err := sendLiteral(cmd, pass); err != nil {
			return err
		}
		cmd = ""
	} else {
		cmd += pass
	}
	if err := write(cmd + "\r\n"); err != nil {
		return fmt.Errorf("writing login command: %w", err)
	}

	var result error
	for {
		line, err := legacyReadLine(br)
		if err != nil {
			return fmt.Errorf("reading login response: %w", err)
		}
		up := strings.ToUpper(line)
		if strings.HasPrefix(up, "A1 OK") {
			result = nil
			break
		} else if strings.HasPrefix(up, "A1 NO") || strings.HasPrefix(up, "A1 BAD") {
			result = errLegacyRejected
			break
		} else if strings.HasPrefix(up, "A1 ") {
			return fmt.Errorf("unexpected login response from legacy imap server: %q", line)
		}
		// Untagged responses, e.g. CAPABILITY, are skipped.
	}

	// Being polite: the outcome is known, so errors during logout don't matter.
	if write("a2 LOGOUT\r\n") == nil {
		for {
			line, err := legacyReadLine(br)
			if err != nil || strings.HasPrefix(strings.ToUpper(line), "A2 ") {
				break
			}
		}
	}
	return result
}

// legacyReadLine reads a response line without CRLF. Literals in untagged data
// are read and dropped, so their contents can't be mistaken for a tagged
// response.
func legacyReadLine(br *bufio.Reader) (string, error) {
	var line string
	for {
		s, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		s = strings.TrimRight(s, "\r\n")
		line += s
		if !strings.HasSuffix(s, "}") {
			return line, nil
		}
		i := strings.LastIndexByte(s, '{')
		if i < 0 {
			return line, nil
		}
		n, err := strconv.ParseInt(strings.TrimSuffix(s[i+1:len(s)-1], "+"), 10, 32)
		if err != nil || n < 0 {
			return line, nil
		}
		if _, err := io.CopyN(io.Discard, br, n); err != nil {
			return "", err
		}
	}
}

// legacyAstring returns s as an IMAP quoted string, or, if it can't be quoted,
// the raw text with literal true for sending as a literal.
func legacyAstring(s string) (string, bool) {
	for _, c := range s {
		if c >= 0x80 || c == '\r' || c == '\n' {
			return s, true
		}
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`, false
}
