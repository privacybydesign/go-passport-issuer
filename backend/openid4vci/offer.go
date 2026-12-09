package openid4vci

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"slices"

	"github.com/privacybydesign/irmago/eudi/oauth2"
	"rsc.io/qr"
)

const txCodeLength = 6

// Offer is a credential offer (OID4VCI §4.1) for one pre-authorized code.
type Offer struct {
	OpenIdUri string // openid-credential-offer://?credential_offer=…
	AvUri     string // the same offer under the av:// scheme the AV profile requires
	// TxCode is empty when the offer has no transaction code. It must reach the
	// user apart from the offer, otherwise it protects nothing.
	TxCode string
}

type credentialOffer struct {
	CredentialIssuer           string                            `json:"credential_issuer"`
	CredentialConfigurationIds []string                          `json:"credential_configuration_ids"`
	Grants                     map[string]preAuthorizedCodeGrant `json:"grants"`
}

type preAuthorizedCodeGrant struct {
	PreAuthorizedCode string               `json:"pre-authorized_code"`
	TxCode            *transactionCodeSpec `json:"tx_code,omitempty"`
}

type transactionCodeSpec struct {
	InputMode string `json:"input_mode"`
	Length    int    `json:"length"`
}

// NewOffer stores a pre-authorized code for session, optionally guarded by a
// numeric transaction code, and returns the offer that carries it.
func NewOffer(store Storage, cfg Config, session Session, withTxCode bool) (Offer, error) {
	code := rand.Text()
	grant := preAuthorizedCodeGrant{PreAuthorizedCode: code}
	stored := preAuthorizedCode{Session: session}
	if withTxCode {
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return Offer{}, err
		}
		stored.TxCode = fmt.Sprintf("%0*d", txCodeLength, n)
		grant.TxCode = &transactionCodeSpec{InputMode: "numeric", Length: txCodeLength}
	}

	raw, err := json.Marshal(stored)
	if err != nil {
		return Offer{}, err
	}
	if err := store.StoreToken(preAuthorizedCodeKey(code), string(raw)); err != nil {
		return Offer{}, fmt.Errorf("failed to store pre-authorized code: %w", err)
	}

	offer, err := json.Marshal(credentialOffer{
		CredentialIssuer:           cfg.issuer(),
		CredentialConfigurationIds: slices.Sorted(maps.Keys(cfg.CredentialConfigurations)),
		Grants:                     map[string]preAuthorizedCodeGrant{oauth2.GrantTypePreAuthorizedCode: grant},
	})
	if err != nil {
		return Offer{}, err
	}
	query := "?credential_offer=" + url.QueryEscape(string(offer))
	return Offer{
		OpenIdUri: "openid-credential-offer://" + query,
		AvUri:     "av://" + query,
		TxCode:    stored.TxCode,
	}, nil
}

// QrCodePng renders an offer URI as a QR code PNG.
func QrCodePng(uri string) ([]byte, error) {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	return code.PNG(), nil
}
