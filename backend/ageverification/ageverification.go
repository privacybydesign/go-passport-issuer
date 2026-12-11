package ageverification

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

type Config struct {
	OrderUrl                  string `json:"order_url"`
	CredentialConfigurationId string `json:"credential_configuration_id"`
}

func (c Config) Validate() error {
	if c.OrderUrl == "" || c.CredentialConfigurationId == "" {
		return errors.New("age_verification needs order_url and credential_configuration_id")
	}
	return nil
}

type Offer struct {
	OpenIdUri string `json:"openid_credential_offer_uri"`
	AvUri     string `json:"av_vci_uri"`
	TxCode    string `json:"tx_code"`
}

// Over18 compares calendar dates: now.AddDate(-18, 0, 0) turns Feb 29 into Mar 1,
// which would make someone born on Mar 1 an adult a day early.
func Over18(dateOfBirth, now time.Time) bool {
	if dateOfBirth.IsZero() {
		return false
	}
	by, bm, bd := dateOfBirth.Date()
	y, m, d := now.UTC().Date()
	return by*10000+int(bm)*100+bd <= (y-18)*10000+int(m)*100+d
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

const preAuthorizedGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

// Order asks the EU reference issuer (eudi-srv-web-issuing-eudiw-py) for an offer
// at its /credentialOfferReq2. That endpoint has no authentication and reads only
// the payload of an unsigned JWT-shaped request.
func (c Config) Order(over18 bool) (Offer, error) {
	payload, err := json.Marshal(map[string]any{
		"credentials": []map[string]any{{
			"credential_configuration_id": c.CredentialConfigurationId,
			"data":                        map[string]any{"age_over_18": over18},
		}},
	})
	if err != nil {
		return Offer{}, err
	}
	request := base64.RawURLEncoding.EncodeToString([]byte("{}")) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."

	resp, err := httpClient.PostForm(c.OrderUrl, url.Values{"request": {request}})
	if err != nil {
		return Offer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Offer{}, fmt.Errorf("order refused with status %d", resp.StatusCode)
	}

	var offer map[string]any
	decoder := json.NewDecoder(resp.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&offer); err != nil {
		return Offer{}, err
	}
	// The issuer puts the one-time code in the offer (as a number); it goes to the app separately.
	grants, _ := offer["grants"].(map[string]any)
	preAuth, _ := grants[preAuthorizedGrant].(map[string]any)
	txCode, _ := preAuth["tx_code"].(map[string]any)
	value, ok := txCode["value"]
	code := fmt.Sprint(value)
	if !ok || code == "" {
		return Offer{}, errors.New("offer without tx_code")
	}
	delete(txCode, "value")

	offerJson, err := json.Marshal(offer)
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
