package openid4vci

import (
	"crypto/rand"
	"log/slog"
	"net/http"
)

func nonceKey(nonce string) string { return "openid4vci:nonce:" + nonce }

// removes it when a proof uses it, so each nonce works once.
func handleNonce(store Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		nonce := rand.Text()
		if err := store.StoreToken(nonceKey(nonce), ""); err != nil {
			slog.Error("failed to store c_nonce", "error", err)
			serverError(w)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJson(w, http.StatusOK, map[string]string{"c_nonce": nonce})
	}
}
