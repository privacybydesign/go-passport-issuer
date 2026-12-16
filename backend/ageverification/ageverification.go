package ageverification

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

// Config is the age_verification section of the config file. It names the issuer
// that issues the age mdocs; only the EU reference issuer is supported so far.
type Config struct {
	EuIssuer *EuIssuerConfig `json:"eu_issuer,omitempty"`
}

func (c Config) Validate() error {
	if c.EuIssuer == nil {
		return errors.New("age_verification needs an issuer: eu_issuer")
	}
	return c.EuIssuer.Validate()
}

type EuIssuerConfig struct {
	OrderUrl                  string `json:"order_url"`
	CredentialConfigurationId string `json:"credential_configuration_id"`
	SigningKeyPath            string `json:"signing_key_path"`
	CertificateChainPath      string `json:"certificate_chain_path"`
}

func (c EuIssuerConfig) Validate() error {
	if c.OrderUrl == "" || c.CredentialConfigurationId == "" || c.SigningKeyPath == "" || c.CertificateChainPath == "" {
		return errors.New("age_verification.eu_issuer needs order_url, credential_configuration_id, signing_key_path and certificate_chain_path")
	}
	return nil
}

// Issuer issues age mdocs with the given claims and returns the offer for the wallet.
type Issuer interface {
	Order(claims map[string]any) (Offer, error)
}

// NewIssuer sets up the issuer the config names.
func NewIssuer(c Config) (Issuer, error) {
	if c.EuIssuer == nil {
		return nil, errors.New("age_verification has no issuer")
	}
	issuer, err := newEuIssuer(*c.EuIssuer)
	if err != nil {
		return nil, err
	}
	return issuer, nil
}

type euIssuer struct {
	config     EuIssuerConfig
	key        *ecdsa.PrivateKey
	x5c        []string
	httpClient *http.Client
}

// newEuIssuer reads the P-256 key that signs orders and its PEM certificate chain, leaf first.
func newEuIssuer(c EuIssuerConfig) (*euIssuer, error) {
	keyPem, err := os.ReadFile(c.SigningKeyPath)
	if err != nil {
		return nil, err
	}
	key, err := jwt.ParseECPrivateKeyFromPEM(keyPem)
	if err != nil {
		return nil, err
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("signing key must be a P-256 key")
	}

	chainPem, err := os.ReadFile(c.CertificateChainPath)
	if err != nil {
		return nil, err
	}
	var x5c []string
	var leaf *x509.Certificate
	for block, rest := pem.Decode(chainPem); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		if leaf == nil {
			if leaf, err = x509.ParseCertificate(block.Bytes); err != nil {
				return nil, err
			}
		}
		x5c = append(x5c, base64.StdEncoding.EncodeToString(block.Bytes))
	}
	if leaf == nil {
		return nil, errors.New("certificate chain has no certificate")
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("signing key does not match the first certificate of the chain")
	}

	return &euIssuer{config: c, key: key, x5c: x5c, httpClient: &http.Client{Timeout: 10 * time.Second}}, nil
}

type Offer struct {
	OpenIdUri string `json:"openid_credential_offer_uri"`
	AvUri     string `json:"av_vci_uri"`
	TxCode    string `json:"tx_code"`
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

// Order asks the EU reference issuer (eudi-srv-web-issuing-eudiw-py, v0.11.0 and
// later) for an offer at its /credentialOfferReq2, with a request signed by a
// certificate the issuer trusts.
func (e *euIssuer) Order(claims map[string]any) (Offer, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"credentials": []map[string]any{{
			"credential_configuration_id": e.config.CredentialConfigurationId,
			"data":                        claims,
		}},
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	token.Header["x5c"] = e.x5c
	request, err := token.SignedString(e.key)
	if err != nil {
		return Offer{}, err
	}

	resp, err := e.httpClient.PostForm(e.config.OrderUrl, url.Values{"request": {request}})
	if err != nil {
		return Offer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Offer{}, fmt.Errorf("order refused with status %d", resp.StatusCode)
	}

	var answer struct {
		CredentialOffer map[string]any `json:"credential_offer"`
		TxCode          any            `json:"tx_code"`
	}
	decoder := json.NewDecoder(resp.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&answer); err != nil {
		return Offer{}, err
	}
	if answer.CredentialOffer == nil {
		return Offer{}, errors.New("answer without credential_offer")
	}
	// The one-time code comes next to the offer; it goes to the app separately.
	var code string
	switch value := answer.TxCode.(type) {
	case json.Number:
		code = value.String()
	case string:
		code = value
	}
	if code == "" {
		return Offer{}, errors.New("answer without tx_code")
	}

	offerJson, err := json.Marshal(answer.CredentialOffer)
	if err != nil {
		return Offer{}, err
	}
	query := "?credential_offer=" + url.QueryEscape(string(offerJson))
	return Offer{
		OpenIdUri: "openid-credential-offer://" + query,
		AvUri:     "av-vci://" + query,
		TxCode:    code,
	}, nil
}
