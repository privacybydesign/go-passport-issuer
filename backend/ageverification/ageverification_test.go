package ageverification

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go-passport-issuer/ageverification/agetest"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/require"
)

func date(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func TestOver18(t *testing.T) {
	now := time.Date(2028, 6, 15, 10, 0, 0, 0, time.UTC)
	require.True(t, AgeOver(18, date(2010, 6, 15), now))
	require.True(t, AgeOver(18, date(2010, 6, 14), now))
	require.False(t, AgeOver(18, date(2010, 6, 16), now))
}

func TestOver18_NotADayEarlyOnFebruary29(t *testing.T) {
	require.False(t, AgeOver(18, date(2010, 3, 1), date(2028, 2, 29)))
	require.True(t, AgeOver(18, date(2010, 2, 28), date(2028, 2, 29)))
}

func TestOver18_BornOnFebruary29(t *testing.T) {
	require.False(t, AgeOver(18, date(2008, 2, 29), date(2026, 2, 28)))
	require.True(t, AgeOver(18, date(2008, 2, 29), date(2026, 3, 1)))
}

func TestAgeClaims_AllPublishedLimitsFromTheDateOfBirth(t *testing.T) {
	fortyFive := AgeClaims(date(1981, 6, 15), date(2026, 6, 15))
	require.Equal(t, map[string]any{
		"age_over_13": true, "age_over_15": true, "age_over_16": true, "age_over_18": true,
		"age_over_21": true, "age_over_23": true, "age_over_25": true, "age_over_27": true,
		"age_over_28": true, "age_over_40": true, "age_over_60": false, "age_over_65": false,
		"age_over_67": false,
	}, fortyFive)
}

func TestAgeClaims_ZeroDateOfBirthIsUnderEveryLimit(t *testing.T) {
	for limit, over := range AgeClaims(time.Time{}, date(2028, 6, 15)) {
		require.Equal(t, false, over, limit)
	}
}

func TestOver18_ZeroDateOfBirthIsNotAdult(t *testing.T) {
	require.False(t, AgeOver(18, time.Time{}, date(2028, 6, 15)))
}

func validConfig(t *testing.T, url string) *Config {
	keyPath, chainPath := agetest.SigningFiles(t)
	c := &Config{
		OrderUrl:                  url,
		CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc",
		SigningKeyPath:            keyPath,
		CertificateChainPath:      chainPath,
	}
	require.NoError(t, c.Load())
	return c
}

const issuerOffer = `{"credential_issuer":"https://issuer.example","credential_configuration_ids":["eu.europa.ec.eudi.age_verification_mdoc"],` +
	`"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"abc",` +
	`"tx_code":{"length":5,"input_mode":"numeric"}}}}`

func TestOrder_SendsSignedRequestWithTheClaims(t *testing.T) {
	var request string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
			request = r.FormValue("request")
		}
		_, _ = w.Write([]byte(`{"credential_offer":` + issuerOffer + `,"tx_code":12345}`))
	}))
	defer server.Close()

	config := validConfig(t, server.URL)
	_, err := config.Order(map[string]any{"age_over_18": true})
	require.NoError(t, err)

	certPem, err := os.ReadFile(config.CertificateChainPath)
	require.NoError(t, err)
	block, _ := pem.Decode(certPem)
	var x5c []any
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(request, claims, func(token *jwt.Token) (any, error) {
		x5c, _ = token.Header["x5c"].([]any)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	require.NoError(t, err)
	require.Equal(t, []any{base64.StdEncoding.EncodeToString(block.Bytes)}, x5c)

	require.Equal(t, []any{map[string]any{
		"credential_configuration_id": "eu.europa.ec.eudi.age_verification_mdoc",
		"data":                        map[string]any{"age_over_18": true},
	}}, claims["credentials"])
	iat, exp := claims["iat"].(float64), claims["exp"].(float64)
	require.InDelta(t, float64(time.Now().Unix()), iat, 5)
	require.Greater(t, exp, iat)
	require.LessOrEqual(t, exp-iat, 3600.0)
}

func TestOrder_ReturnsLinksAndTxCode(t *testing.T) {
	for _, txCode := range []string{`12345`, `"12345"`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"credential_offer":` + issuerOffer + `,"tx_code":` + txCode + `}`))
		}))
		offer, err := validConfig(t, server.URL).Order(map[string]any{"age_over_18": true})
		server.Close()
		require.NoError(t, err)
		require.Equal(t, "12345", offer.TxCode)

		openId, err := url.Parse(offer.OpenIdUri)
		require.NoError(t, err)
		require.Equal(t, "openid-credential-offer", openId.Scheme)
		av, err := url.Parse(offer.AvUri)
		require.NoError(t, err)
		require.Equal(t, "av-vci", av.Scheme)
		require.Equal(t, openId.RawQuery, av.RawQuery)
		require.JSONEq(t, issuerOffer, openId.Query().Get("credential_offer"))
	}
}

func TestOrder_RefusedOrderIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	_, err := validConfig(t, server.URL).Order(map[string]any{"age_over_18": true})
	require.ErrorContains(t, err, "400")
}

func TestOrder_AnswerWithoutOfferOrTxCodeIsAnError(t *testing.T) {
	bodies := []string{`{}`, `{"tx_code":12345}`, `{"credential_offer":null,"tx_code":12345}`, `{"credential_offer":` + issuerOffer + `}`}
	for _, txCode := range []string{`null`, `true`, `""`, `{}`} {
		bodies = append(bodies, `{"credential_offer":`+issuerOffer+`,"tx_code":`+txCode+`}`)
	}
	for _, body := range bodies {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := validConfig(t, server.URL).Order(map[string]any{"age_over_18": true})
		server.Close()
		require.Error(t, err, body)
	}
}

func TestLoad_KeyMustMatchTheCertificate(t *testing.T) {
	c := validConfig(t, "https://issuer.example/credentialOfferReq2")
	c.SigningKeyPath, _ = agetest.SigningFiles(t)
	require.ErrorContains(t, c.Load(), "certificate")
}

func TestLoad_MissingFilesAreAnError(t *testing.T) {
	c := validConfig(t, "https://issuer.example/credentialOfferReq2")
	c.CertificateChainPath = filepath.Join(t.TempDir(), "missing.pem")
	require.Error(t, c.Load())
}

func TestValidate(t *testing.T) {
	valid := *validConfig(t, "https://issuer.example/credentialOfferReq2")
	require.NoError(t, valid.Validate())
	for _, clear := range []func(*Config){
		func(c *Config) { c.OrderUrl = "" },
		func(c *Config) { c.CredentialConfigurationId = "" },
		func(c *Config) { c.SigningKeyPath = "" },
		func(c *Config) { c.CertificateChainPath = "" },
	} {
		c := valid
		clear(&c)
		require.Error(t, c.Validate())
	}
}
