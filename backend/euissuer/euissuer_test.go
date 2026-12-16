package euissuer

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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/require"
)

// signingFiles writes a fresh P-256 key and a self-signed certificate for it, so no key is kept in the repo.
func signingFiles(t *testing.T) (keyPath, chainPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-passport-issuer-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	keyPath, chainPath = filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer}), 0o600))
	require.NoError(t, os.WriteFile(chainPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0o600))
	return keyPath, chainPath
}

func validConfig(t *testing.T, url string) Config {
	keyPath, chainPath := signingFiles(t)
	return Config{OrderUrl: url, SigningKeyPath: keyPath, CertificateChainPath: chainPath}
}

func newTestIssuer(t *testing.T, url string) *Issuer {
	issuer, err := New(validConfig(t, url))
	require.NoError(t, err)
	return issuer
}

const credentialId = "eu.europa.ec.eudi.age_verification_mdoc"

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
	issuer, err := New(config)
	require.NoError(t, err)
	_, _, err = issuer.Order(credentialId, map[string]any{"age_over_18": true})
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

func TestOrder_ReturnsOfferAndTxCode(t *testing.T) {
	for _, txCode := range []string{`12345`, `"12345"`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"credential_offer":` + issuerOffer + `,"tx_code":` + txCode + `}`))
		}))
		offer, code, err := newTestIssuer(t, server.URL).Order(credentialId, map[string]any{"age_over_18": true})
		server.Close()
		require.NoError(t, err)
		require.Equal(t, "12345", code)
		require.JSONEq(t, issuerOffer, offer)
	}
}

func TestOrder_RefusedOrderIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	_, _, err := newTestIssuer(t, server.URL).Order(credentialId, map[string]any{"age_over_18": true})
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
		_, _, err := newTestIssuer(t, server.URL).Order(credentialId, map[string]any{"age_over_18": true})
		server.Close()
		require.Error(t, err, body)
	}
}

func TestNew_KeyMustMatchTheCertificate(t *testing.T) {
	config := validConfig(t, "https://issuer.example/credentialOfferReq2")
	config.SigningKeyPath, _ = signingFiles(t)
	_, err := New(config)
	require.ErrorContains(t, err, "certificate")
}

func TestNew_MissingFilesAreAnError(t *testing.T) {
	config := validConfig(t, "https://issuer.example/credentialOfferReq2")
	config.CertificateChainPath = filepath.Join(t.TempDir(), "missing.pem")
	_, err := New(config)
	require.Error(t, err)
}

func TestValidate(t *testing.T) {
	valid := validConfig(t, "https://issuer.example/credentialOfferReq2")
	require.NoError(t, valid.Validate())
	for _, clear := range []func(*Config){
		func(c *Config) { c.OrderUrl = "" },
		func(c *Config) { c.SigningKeyPath = "" },
		func(c *Config) { c.CertificateChainPath = "" },
	} {
		c := valid
		clear(&c)
		require.Error(t, c.Validate())
	}
}
