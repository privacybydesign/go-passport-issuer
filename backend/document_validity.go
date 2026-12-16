package main

import (
	"fmt"
	"time"
)

// MAX_CREDENTIAL_VALIDITY_YEARS is how long an issued credential is valid at
// most; it is cut short when the document expires sooner.
const MAX_CREDENTIAL_VALIDITY_YEARS = 1

// endOfValidity returns the moment a document with the given date of expiry
// stops being valid. A document is valid through its date of expiry, so that
// is the start of the next day, in UTC, which the chip dates are parsed in.
func endOfValidity(dateOfExpiry time.Time) time.Time {
	y, m, d := dateOfExpiry.UTC().Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC)
}

// isExpired reports whether a document with the given date of expiry is no
// longer valid at now. A zero date, an expiry the chip did not give, counts
// as expired: the issuer does not vouch for a document it cannot date.
func isExpired(dateOfExpiry, now time.Time) bool {
	return !now.Before(endOfValidity(dateOfExpiry))
}

// credentialValidUntil returns when a credential issued at now for a document
// with the given date of expiry expires: MAX_CREDENTIAL_VALIDITY_YEARS from
// now, or when the document stops being valid, whichever comes first. It
// returns an error when that moment has passed, which is when the document
// has expired.
func credentialValidUntil(dateOfExpiry, now time.Time) (time.Time, error) {
	validUntil := now.AddDate(MAX_CREDENTIAL_VALIDITY_YEARS, 0, 0)
	if end := endOfValidity(dateOfExpiry); end.Before(validUntil) {
		validUntil = end
	}
	if !now.Before(validUntil) {
		return time.Time{}, fmt.Errorf("document expired on %s", dateOfExpiry.Format(DATE_FORMAT_CYMD))
	}
	return validUntil, nil
}
