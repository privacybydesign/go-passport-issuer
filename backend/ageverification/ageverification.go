// Package ageverification is the age verification flow: a passport scan that
// ends in EU proof-of-age mdocs over OpenID4VCI. It is separate from the IRMA
// passport flow and only calls that flow's checks, never changes them.
package ageverification

import "github.com/gorilla/mux"

// Config is the age verification part's own config. Without it in config.json
// the part is off.
type Config struct{}

// RegisterRoutes adds the age verification endpoints.
func RegisterRoutes(router *mux.Router, cfg Config) {}
