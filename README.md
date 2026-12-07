# Eigenpost's fork of mox

A fork of [mox](https://github.com/mjl-/mox), the mail server, that adds:

- **Sieve filtering** at delivery: fileinto, reject, envelope, copy, body, variables, vacation,
  relational, imap4flags, date, mailbox and redirect.
- **ManageSieve** (RFC 5804), to manage the scripts.
- **SORT and UID SORT** (RFC 5256) in IMAP.
- **CalDAV** (RFC 4791) calendars, with sync-collection (RFC 6578) and `/.well-known/caldav`.
- **Admin API** calls for an account's suppression list, junk filter, rejects mailbox and retired
  periods.
