package openid4vci

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
)

// memoryStorage mirrors main.InMemoryTokenStorage: RemoveToken fails when the key is absent.
type memoryStorage struct {
	mu sync.Mutex
	m  map[string]string
}

func newMemoryStorage() *memoryStorage { return &memoryStorage{m: map[string]string{}} }

func (s *memoryStorage) StoreToken(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func (s *memoryStorage) RetrieveToken(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	if !ok {
		return "", fmt.Errorf("not found: %s", k)
	}
	return v, nil
}

func (s *memoryStorage) RemoveToken(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[k]; !ok {
		return fmt.Errorf("not found: %s", k)
	}
	delete(s.m, k)
	return nil
}

var testDateOfBirth = time.Date(2000, 2, 29, 0, 0, 0, 0, time.UTC)

func storePreAuthorizedCode(t *testing.T, store Storage, code, txCode string) {
	t.Helper()
	raw, err := json.Marshal(preAuthorizedCode{Session: Session{DateOfBirth: testDateOfBirth}, TxCode: txCode})
	require.NoError(t, err)
	require.NoError(t, store.StoreToken(preAuthorizedCodeKey(code), string(raw)))
}

func postToken(t *testing.T, store Storage, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	RegisterRoutes(router, testConfig(t), store)
	req := httptest.NewRequest(http.MethodPost, "/openid4vci/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func preAuthForm(code string) url.Values {
	return url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {code},
	}
}

func requireTokenError(t *testing.T, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, code, body.Error)
}

func TestTokenPreAuthorizedCode(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "")

	rec := postToken(t, store, preAuthForm("code-1"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.NotEmpty(t, body.AccessToken)
	require.Equal(t, "Bearer", body.TokenType)

	// The credential endpoint finds the date of birth through the access token.
	raw, err := store.RetrieveToken(accessTokenKey(body.AccessToken))
	require.NoError(t, err)
	var s Session
	require.NoError(t, json.Unmarshal([]byte(raw), &s))
	require.True(t, testDateOfBirth.Equal(s.DateOfBirth))
}

func TestTokenPreAuthorizedCodeIsSingleUse(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "")

	require.Equal(t, http.StatusOK, postToken(t, store, preAuthForm("code-1")).Code)
	requireTokenError(t, postToken(t, store, preAuthForm("code-1")), "invalid_grant")
}

func TestTokenRejectsUnknownPreAuthorizedCode(t *testing.T) {
	requireTokenError(t, postToken(t, newMemoryStorage(), preAuthForm("nope")), "invalid_grant")
}

func TestTokenRejectsMissingPreAuthorizedCode(t *testing.T) {
	requireTokenError(t, postToken(t, newMemoryStorage(), preAuthForm("")), "invalid_request")
}

func TestTokenRejectsUnsupportedGrantType(t *testing.T) {
	form := url.Values{"grant_type": {"client_credentials"}}
	requireTokenError(t, postToken(t, newMemoryStorage(), form), "unsupported_grant_type")
}

func TestTokenTxCode(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "123456")

	form := preAuthForm("code-1")
	form.Set("tx_code", "123456")
	require.Equal(t, http.StatusOK, postToken(t, store, form).Code)
}

func TestTokenMissingTxCodeKeepsTheCode(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "123456")

	requireTokenError(t, postToken(t, store, preAuthForm("code-1")), "invalid_request")

	form := preAuthForm("code-1")
	form.Set("tx_code", "123456")
	require.Equal(t, http.StatusOK, postToken(t, store, form).Code)
}

func TestTokenWrongTxCodeBurnsTheCode(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "123456")

	form := preAuthForm("code-1")
	form.Set("tx_code", "000000")
	requireTokenError(t, postToken(t, store, form), "invalid_grant")

	form.Set("tx_code", "123456")
	requireTokenError(t, postToken(t, store, form), "invalid_grant")
}

func TestTokenRejectsUnexpectedTxCode(t *testing.T) {
	store := newMemoryStorage()
	storePreAuthorizedCode(t, store, "code-1", "")

	form := preAuthForm("code-1")
	form.Set("tx_code", "123456")
	requireTokenError(t, postToken(t, store, form), "invalid_request")
}

func TestAuthorizationServerAllowsAnonymousPreAuthorizedAccess(t *testing.T) {
	var raw map[string]any
	require.NoError(t, json.Unmarshal(get(t, testConfig(t), "/.well-known/oauth-authorization-server").Body.Bytes(), &raw))
	require.Equal(t, true, raw["pre-authorized_grant_anonymous_access_supported"])
}
