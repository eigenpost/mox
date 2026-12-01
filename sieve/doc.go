// Package sieve implements the Sieve email filtering language, RFC 5228.
//
// Scripts are parsed and checked with Parse, and run for a message with
// Script.Run, which returns the actions to take. Taking the actions, such as
// storing the message or sending replies, is left to the caller.
//
// Supported extensions: fileinto, reject (RFC 5429), envelope, copy (RFC 3894),
// body (RFC 5173), variables (RFC 5229), vacation (RFC 5230), relational (RFC
// 5231), imap4flags (RFC 5232), date (RFC 5260), mailbox (RFC 5490), and the
// comparators i;ascii-numeric (RFC 4790) and i;unicode-casemap (RFC 5051).
package sieve
