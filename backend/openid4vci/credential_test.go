package openid4vci

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/privacybydesign/irmago/eudi/credentials/proofs"
	"github.com/stretchr/testify/require"
)

const testIssuer = "https://issuer.example"

type fakeMinter struct {
	dateOfBirth time.Time
	keys        []*ecdsa.PublicKey
}

func (m *fakeMinter) Mint(dateOfBirth time.Time, deviceKeys []*ecdsa.PublicKey, _ time.Time) ([][]byte, error) {
	m.dateOfBirth, m.keys = dateOfBirth, deviceKeys
	out := make([][]byte, len(deviceKeys))
	for i := range deviceKeys {
		out[i] = []byte{0xa2, byte(i)}
	}
	return out, nil
}

type credentialFixture struct {
	store       *memoryStorage
	minter      *fakeMinter
	accessToken string
	nonce       string
}

func newCredentialFixture(t *testing.T) *credentialFixture {
	t.Helper()
	f := &credentialFixture{store: newMemoryStorage(), minter: &fakeMinter{}, accessToken: "token-1", nonce: "nonce-1"}
	raw, err := json.Marshal(Session{DateOfBirth: testDateOfBirth})
	require.NoError(t, err)
	require.NoError(t, f.store.StoreToken(accessTokenKey(f.accessToken), string(raw)))
	require.NoError(t, f.store.StoreToken(nonceKey(f.nonce), ""))
	return f
}

func newDeviceKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// walletProof builds a proof the way irmago's wallet does for a cose_key binding.
func walletProof(t *testing.T, key *ecdsa.PrivateKey, audience string, nonce *string, now time.Time) string {
	t.Helper()
	clock := jwt.ClockFunc(func() time.Time { return now })
	proof, err := proofs.NewJwtProofBuilder("", audience, jwa.ES256(), nonce, clock, proofs.CryptographicBindingMethod_COSE).Build(key)
	require.NoError(t, err)
	return proof.(string)
}

// rawProof signs claims with signer while the header carries headerKey, for cases the wallet never builds.
func rawProof(t *testing.T, signer *ecdsa.PrivateKey, headerKey *ecdsa.PublicKey, typ string, claims map[string]any) string {
	t.Helper()
	pub, err := jwk.Import[jwk.Key](headerKey)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.TypeKey, typ))
	require.NoError(t, headers.Set(jws.JWKKey, pub))
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), signer, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func (f *credentialFixture) post(t *testing.T, accessToken string, body any) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	RegisterRoutes(router, testConfig(t), f.store, f.minter)
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/openid4vci/credential", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func credentialRequest(jwtProofs ...string) map[string]any {
	return map[string]any{
		"credential_configuration_id": "proof_of_age",
		"proofs":                      map[string]any{"jwt": jwtProofs},
	}
}

func TestCredentialIssuesOneMdocPerProof(t *testing.T) {
	f := newCredentialFixture(t)
	k1, k2 := newDeviceKey(t), newDeviceKey(t)
	now := time.Now()

	rec := f.post(t, f.accessToken, credentialRequest(
		walletProof(t, k1, testIssuer, &f.nonce, now),
		walletProof(t, k2, testIssuer, &f.nonce, now),
	))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var body struct {
		Credentials []struct {
			Credential string `json:"credential"`
		} `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Credentials, 2)
	for i, c := range body.Credentials {
		raw, err := base64.RawURLEncoding.DecodeString(c.Credential)
		require.NoError(t, err)
		require.Equal(t, []byte{0xa2, byte(i)}, raw)
	}

	require.True(t, testDateOfBirth.Equal(f.minter.dateOfBirth))
	require.Len(t, f.minter.keys, 2)
	require.True(t, k1.PublicKey.Equal(f.minter.keys[0]))
	require.True(t, k2.PublicKey.Equal(f.minter.keys[1]))
}

func TestCredentialConsumesNonceAndAccessToken(t *testing.T) {
	f := newCredentialFixture(t)
	proof := walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, time.Now())
	require.Equal(t, http.StatusOK, f.post(t, f.accessToken, credentialRequest(proof)).Code)

	_, err := f.store.RetrieveToken(nonceKey(f.nonce))
	require.Error(t, err)
	_, err = f.store.RetrieveToken(accessTokenKey(f.accessToken))
	require.Error(t, err)
}

func TestCredentialRejectsReusedNonce(t *testing.T) {
	f := newCredentialFixture(t)
	proof := walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, time.Now())
	require.Equal(t, http.StatusOK, f.post(t, f.accessToken, credentialRequest(proof)).Code)

	// A second access token does not make the spent nonce valid again.
	raw, err := json.Marshal(Session{DateOfBirth: testDateOfBirth})
	require.NoError(t, err)
	require.NoError(t, f.store.StoreToken(accessTokenKey("token-2"), string(raw)))
	requireError(t, f.post(t, "token-2", credentialRequest(proof)), "invalid_nonce")
}

func TestCredentialRejectsUnknownNonce(t *testing.T) {
	f := newCredentialFixture(t)
	other := "never-handed-out"
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newDeviceKey(t), testIssuer, &other, time.Now()),
	)), "invalid_nonce")

	// The access token survives, so the wallet can retry with a fresh nonce.
	_, err := f.store.RetrieveToken(accessTokenKey(f.accessToken))
	require.NoError(t, err)
}

func TestCredentialRejectsProofWithoutNonce(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newDeviceKey(t), testIssuer, nil, time.Now()),
	)), "invalid_proof")
}

func TestCredentialRejectsWrongAudience(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newDeviceKey(t), "https://other.example", &f.nonce, time.Now()),
	)), "invalid_proof")
}

func TestCredentialRejectsProofFromTheFuture(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, time.Now().Add(time.Hour)),
	)), "invalid_proof")
}

func TestCredentialRejectsWrongTyp(t *testing.T) {
	f := newCredentialFixture(t)
	key := newDeviceKey(t)
	claims := map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": f.nonce}
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		rawProof(t, key, &key.PublicKey, "JWT", claims),
	)), "invalid_proof")
}

func TestCredentialRejectsProofNotSignedByHeaderKey(t *testing.T) {
	f := newCredentialFixture(t)
	claims := map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": f.nonce}
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		rawProof(t, newDeviceKey(t), &newDeviceKey(t).PublicKey, "openid4vci-proof+jwt", claims),
	)), "invalid_proof")
}

func TestCredentialRejectsDuplicateKeys(t *testing.T) {
	f := newCredentialFixture(t)
	key := newDeviceKey(t)
	now := time.Now()
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, key, testIssuer, &f.nonce, now),
		walletProof(t, key, testIssuer, &f.nonce, now),
	)), "invalid_proof")
}

func TestCredentialRejectsMoreProofsThanTheBatchSize(t *testing.T) {
	f := newCredentialFixture(t)
	now := time.Now()
	var many []string
	for range 31 {
		many = append(many, walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, now))
	}
	requireError(t, f.post(t, f.accessToken, credentialRequest(many...)), "invalid_proof")
}

func TestCredentialRejectsMissingProofs(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, map[string]any{
		"credential_configuration_id": "proof_of_age",
	}), "invalid_proof")
}

func TestCredentialRejectsUnknownConfiguration(t *testing.T) {
	f := newCredentialFixture(t)
	body := credentialRequest(walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, time.Now()))
	body["credential_configuration_id"] = "pid"
	requireError(t, f.post(t, f.accessToken, body), "unknown_credential_configuration")
}

func TestCredentialRequiresValidAccessToken(t *testing.T) {
	f := newCredentialFixture(t)
	body := credentialRequest(walletProof(t, newDeviceKey(t), testIssuer, &f.nonce, time.Now()))

	for _, token := range []string{"", "not-a-token"} {
		rec := f.post(t, token, body)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Contains(t, rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
	}
	// A rejected request must not spend the nonce.
	_, err := f.store.RetrieveToken(nonceKey(f.nonce))
	require.NoError(t, err)
}

func TestCredentialRouteNeedsAMinter(t *testing.T) {
	router := mux.NewRouter()
	RegisterRoutes(router, testConfig(t), newMemoryStorage(), nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/openid4vci/credential", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
}
