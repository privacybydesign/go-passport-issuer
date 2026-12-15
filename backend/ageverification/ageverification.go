package ageverification

import (
	"errors"
	"fmt"
	"net/url"
	"time"
)

// Config is the age_verification section of the config file: which credential
// to order from the issuer.
type Config struct {
	Enabled                   *bool  `json:"enabled,omitempty"`
	CredentialConfigurationId string `json:"credential_configuration_id"`
}

func (c Config) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

func (c Config) Validate() error {
	if c.CredentialConfigurationId == "" {
		return errors.New("age_verification needs credential_configuration_id")
	}
	return nil
}

type Offer struct {
	OpenIdUri string `json:"openid_credential_offer_uri"`
	AvUri     string `json:"av_vci_uri"`
	TxCode    string `json:"tx_code"`
}

// NewOffer turns a credential offer into the links the app opens. The one-time
// code goes to the app next to the links, not in them.
func NewOffer(credentialOffer, txCode string) Offer {
	query := "?credential_offer=" + url.QueryEscape(credentialOffer)
	return Offer{
		OpenIdUri: "openid-credential-offer://" + query,
		AvUri:     "av-vci://" + query,
		TxCode:    txCode,
	}
}

// AgeOver compares calendar dates: now.AddDate(-years, 0, 0) turns Feb 29 into Mar 1,
// which would make someone born on Mar 1 that age a day early.
func AgeOver(years int, dateOfBirth, now time.Time) bool {
	if dateOfBirth.IsZero() {
		return false
	}
	by, bm, bd := dateOfBirth.Date()
	y, m, d := now.UTC().Date()
	return by*10000+int(bm)*100+bd <= (y-years)*10000+int(m)*100+d
}

// The age limits the EU issuer publishes for the age verification mdoc. Every
// one is issued, true or false, so a verifier gets an answer to whichever it asks.
var ageLimits = []int{13, 15, 16, 18, 21, 23, 25, 27, 28, 40, 60, 65, 67}

// AgeClaims returns age_over_NN for every published limit; never the date of birth.
func AgeClaims(dateOfBirth, now time.Time) map[string]any {
	claims := make(map[string]any, len(ageLimits))
	for _, years := range ageLimits {
		claims[fmt.Sprintf("age_over_%d", years)] = AgeOver(years, dateOfBirth, now)
	}
	return claims
}
