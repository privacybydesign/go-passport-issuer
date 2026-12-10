// Package ageverification is the age verification flow: a passport scan that
// ends in EU proof-of-age mdocs over OpenID4VCI. It is separate from the IRMA
// passport flow and only calls that flow's checks, never changes them.
package ageverification

// Config is the age verification flow's own config. Without it in config.json
// the flow is off.
type Config struct{}
