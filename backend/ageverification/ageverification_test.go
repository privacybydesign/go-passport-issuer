package ageverification

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func date(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func TestOver18(t *testing.T) {
	now := time.Date(2028, 6, 15, 10, 0, 0, 0, time.UTC)
	require.True(t, Over18(date(2010, 6, 15), now))
	require.True(t, Over18(date(2010, 6, 14), now))
	require.False(t, Over18(date(2010, 6, 16), now))
}

func TestOver18_NotADayEarlyOnFebruary29(t *testing.T) {
	require.False(t, Over18(date(2010, 3, 1), date(2028, 2, 29)))
	require.True(t, Over18(date(2010, 2, 28), date(2028, 2, 29)))
}

func TestOver18_BornOnFebruary29(t *testing.T) {
	require.False(t, Over18(date(2008, 2, 29), date(2026, 2, 28)))
	require.True(t, Over18(date(2008, 2, 29), date(2026, 3, 1)))
}

func TestOver18_ZeroDateOfBirthIsNotAdult(t *testing.T) {
	require.False(t, Over18(time.Time{}, date(2028, 6, 15)))
}

func validConfig(url string) Config {
	return Config{OrderUrl: url, OrderToken: "secret", CredentialConfigurationId: "proof_of_age"}
}

func TestOrder_SendsAge18ClaimAndReturnsOffer(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		_, _ = w.Write([]byte(`{"openid_credential_offer_uri":"openid-credential-offer://?x","av_vci_uri":"av-vci://?x"}`))
	}))
	defer server.Close()

	offer, err := validConfig(server.URL).Order(true)
	require.NoError(t, err)
	require.Equal(t, Offer{OpenIdUri: "openid-credential-offer://?x", AvUri: "av-vci://?x"}, offer)
	require.Equal(t, "Bearer secret", gotAuth)
	require.Equal(t, map[string]any{
		"credential_configuration_id": "proof_of_age",
		"claims":                      map[string]any{"age_over_18": true},
	}, gotBody)
}

func TestOrder_RefusedOrderIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	_, err := validConfig(server.URL).Order(true)
	require.ErrorContains(t, err, "401")
}

func TestOrder_OfferWithoutUriIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	_, err := validConfig(server.URL).Order(true)
	require.Error(t, err)
}

func TestValidate(t *testing.T) {
	require.NoError(t, validConfig("https://issuer.example/openid4vci/order").Validate())
	require.Error(t, Config{OrderToken: "secret", CredentialConfigurationId: "proof_of_age"}.Validate())
	require.Error(t, Config{OrderUrl: "https://issuer.example", CredentialConfigurationId: "proof_of_age"}.Validate())
	require.Error(t, Config{OrderUrl: "https://issuer.example", OrderToken: "secret"}.Validate())
}
