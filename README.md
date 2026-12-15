# Eigenpost's fork of mox

A fork of [mox](https://github.com/mjl-/mox), the mail server, that adds:

- **Sieve filtering** at delivery: fileinto, reject, envelope, copy, body, variables, vacation,
  relational, imap4flags, date, mailbox and redirect.
- **ManageSieve** (RFC 5804), to manage the scripts.
- **SORT and UID SORT** (RFC 5256) in IMAP.
- **CalDAV** (RFC 4791) calendars, with sync-collection (RFC 6578) and `/.well-known/caldav`.
- **CardDAV** (RFC 6352) contacts, one address book per account, with sync-collection and
  `/.well-known/carddav`: listeners `CardDAVHTTP`/`CardDAVHTTPS`, default path `/dav/card/`. Same
  sign-in as CalDAV; app passwords of scope calendar open both.
- **Admin API** calls for an account's suppression list, junk filter, rejects mailbox and retired
  periods.
- **Handed-in certificates**: admin API calls `CertificateAdd(chainPEM, keyPEM)`, `Certificates()` and
  `CertificateRemove(name)` take certificates ordered elsewhere, such as wildcards ordered with a DNS
  proof. mox serves them instead of its ACME certificates for the names they cover (exact, or a wildcard
  one label deep), except to incoming SMTP, which keeps ACME's certificates so DANE records stay right.
  Each name must be one mox serves, or a wildcard over one. They are kept in
  `<DataDir>/handed-certs/`, one file per certificate named after its first name, and read at start.
