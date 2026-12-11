package ageverification

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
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

func validConfig(t *testing.T, url string) *Config {
	keyPath, chainPath := signingFiles(t)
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

func TestOrder_SendsSignedRequestWithAgeOver18(t *testing.T) {
	var request string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
			request = r.FormValue("request")
		}
		_, _ = w.Write([]byte(`{"credential_offer":` + issuerOffer + `,"tx_code":12345}`))
	}))
	defer server.Close()

	config := validConfig(t, server.URL)
	_, err := config.Order(true)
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
		offer, err := validConfig(t, server.URL).Order(true)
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

	_, err := validConfig(t, server.URL).Order(true)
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
		_, err := validConfig(t, server.URL).Order(true)
		server.Close()
		require.Error(t, err, body)
	}
}

func TestLoad_KeyMustMatchTheCertificate(t *testing.T) {
	c := validConfig(t, "https://issuer.example/credentialOfferReq2")
	c.SigningKeyPath, _ = signingFiles(t)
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

// signingFiles writes a fresh P-256 key and a self-signed certificate for it.
func signingFiles(t testing.TB) (keyPath, chainPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-passport-issuer-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	keyPath, chainPath = filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pem")
	writePem(t, keyPath, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})
	writePem(t, chainPath, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return keyPath, chainPath
}

func writePem(t testing.TB, path string, block *pem.Block) {
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}
