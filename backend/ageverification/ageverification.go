package ageverification

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

type Config struct {
	OrderUrl                  string `json:"order_url"`
	OrderToken                string `json:"order_token"`
	CredentialConfigurationId string `json:"credential_configuration_id"`
}

func (c Config) Validate() error {
	if c.OrderUrl == "" || c.OrderToken == "" || c.CredentialConfigurationId == "" {
		return errors.New("age_verification needs order_url, order_token and credential_configuration_id")
	}
	return nil
}

type Offer struct {
	OpenIdUri string `json:"openid_credential_offer_uri"`
	AvUri     string `json:"av_vci_uri"`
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

func (c Config) Order(over18 bool) (Offer, error) {
	body, err := json.Marshal(map[string]any{
		"credential_configuration_id": c.CredentialConfigurationId,
		"claims":                      map[string]any{"age_over_18": over18},
	})
	if err != nil {
		return Offer{}, err
	}
	req, err := http.NewRequest(http.MethodPost, c.OrderUrl, bytes.NewReader(body))
	if err != nil {
		return Offer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.OrderToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return Offer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Offer{}, fmt.Errorf("order refused with status %d", resp.StatusCode)
	}

	var offer Offer
	if err := json.NewDecoder(resp.Body).Decode(&offer); err != nil {
		return Offer{}, err
	}
	if offer.AvUri == "" || offer.OpenIdUri == "" {
		return Offer{}, errors.New("offer without uri")
	}
	return offer, nil
}
