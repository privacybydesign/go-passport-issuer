// Package euissuer orders credentials from the EU reference issuer
// (eudi-srv-web-issuing-eudiw-py, v0.11.0 and later) at its /credentialOfferReq2.
package euissuer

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

type Config struct {
	OrderUrl             string `json:"order_url"`
	SigningKeyPath       string `json:"signing_key_path"`
	CertificateChainPath string `json:"certificate_chain_path"`
}

func (c Config) Validate() error {
	if c.OrderUrl == "" || c.SigningKeyPath == "" || c.CertificateChainPath == "" {
		return errors.New("eu_issuer needs order_url, signing_key_path and certificate_chain_path")
	}
	return nil
}

type Issuer struct {
	orderUrl   string
	key        *ecdsa.PrivateKey
	x5c        []string
	httpClient *http.Client
}

// New reads the P-256 key that signs orders and its PEM certificate chain, leaf first.
func New(c Config) (*Issuer, error) {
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

	return &Issuer{orderUrl: c.OrderUrl, key: key, x5c: x5c, httpClient: &http.Client{Timeout: 10 * time.Second}}, nil
}

// Order asks for an offer of the credential with these claims, with a request signed
// by a certificate the issuer trusts. It returns the credential offer as JSON and the
// one-time code the issuer sends next to it.
func (i *Issuer) Order(credentialConfigurationId string, claims map[string]any) (credentialOffer, txCode string, err error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"credentials": []map[string]any{{
			"credential_configuration_id": credentialConfigurationId,
			"data":                        claims,
		}},
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	token.Header["x5c"] = i.x5c
	request, err := token.SignedString(i.key)
	if err != nil {
		return "", "", err
	}

	resp, err := i.httpClient.PostForm(i.orderUrl, url.Values{"request": {request}})
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("order refused with status %d", resp.StatusCode)
	}

	var answer struct {
		CredentialOffer map[string]any `json:"credential_offer"`
		TxCode          any            `json:"tx_code"`
	}
	decoder := json.NewDecoder(resp.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&answer); err != nil {
		return "", "", err
	}
	if answer.CredentialOffer == nil {
		return "", "", errors.New("answer without credential_offer")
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
		return "", "", errors.New("answer without tx_code")
	}

	offerJson, err := json.Marshal(answer.CredentialOffer)
	if err != nil {
		return "", "", err
	}
	return string(offerJson), code, nil
}
