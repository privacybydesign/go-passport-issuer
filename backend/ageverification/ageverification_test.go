package ageverification

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	return Config{OrderUrl: url, CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc"}
}

const issuerOffer = `{"credential_issuer":"https://issuer.example","credential_configuration_ids":["eu.europa.ec.eudi.age_verification_mdoc"],` +
	`"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"abc",` +
	`"tx_code":{"length":5,"input_mode":"numeric","value":12345}}}}`

func TestOrder_SendsAgeOver18AndReturnsLinksAndTxCode(t *testing.T) {
	var gotPayload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		parts := strings.Split(r.FormValue("request"), ".")
		require.Len(t, parts, 3)
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(payload, &gotPayload))
		_, _ = w.Write([]byte(issuerOffer))
	}))
	defer server.Close()

	offer, err := validConfig(server.URL).Order(true)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"credentials": []any{map[string]any{
		"credential_configuration_id": "eu.europa.ec.eudi.age_verification_mdoc",
		"data":                        map[string]any{"age_over_18": true},
	}}}, gotPayload)
	require.Equal(t, "12345", offer.TxCode)

	openId, err := url.Parse(offer.OpenIdUri)
	require.NoError(t, err)
	require.Equal(t, "openid-credential-offer", openId.Scheme)
	av, err := url.Parse(offer.AvUri)
	require.NoError(t, err)
	require.Equal(t, "av-vci", av.Scheme)
	require.Equal(t, openId.RawQuery, av.RawQuery)

	var linked map[string]any
	require.NoError(t, json.Unmarshal([]byte(openId.Query().Get("credential_offer")), &linked))
	preAuth := linked["grants"].(map[string]any)["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]any)
	require.Equal(t, "abc", preAuth["pre-authorized_code"])
	require.Equal(t, map[string]any{"length": 5.0, "input_mode": "numeric"}, preAuth["tx_code"])
}

func TestOrder_RefusedOrderIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	_, err := validConfig(server.URL).Order(true)
	require.ErrorContains(t, err, "400")
}

func TestOrder_OfferWithoutTxCodeIsAnError(t *testing.T) {
	for _, body := range []string{`{}`, `{"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"abc"}}}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := validConfig(server.URL).Order(true)
		require.Error(t, err, body)
		server.Close()
	}
}

func TestValidate(t *testing.T) {
	require.NoError(t, validConfig("https://issuer.example/credentialOfferReq2").Validate())
	require.Error(t, Config{CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc"}.Validate())
	require.Error(t, Config{OrderUrl: "https://issuer.example/credentialOfferReq2"}.Validate())
}
