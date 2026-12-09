package openid4vci

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

func postNonce(t *testing.T, store Storage) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	RegisterRoutes(router, testConfig(t), store, nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/openid4vci/nonce", nil))
	return rec
}

func TestNonceIsFreshStoredAndUncacheable(t *testing.T) {
	store := newMemoryStorage()

	nonces := map[string]bool{}
	for range 2 {
		rec := postNonce(t, store)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

		var body wallet.NonceResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.NotEmpty(t, body.Nonce)

		// The credential endpoint consumes the nonce by removing it.
		_, err := store.RetrieveToken(nonceKey(body.Nonce))
		require.NoError(t, err)
		nonces[body.Nonce] = true
	}
	require.Len(t, nonces, 2)
}

type failingStorage struct{ memoryStorage }

func (*failingStorage) StoreToken(string, string) error { return errors.New("storage down") }

func TestNonceStorageFailure(t *testing.T) {
	rec := postNonce(t, &failingStorage{})
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.NotContains(t, rec.Body.String(), "c_nonce")
}
