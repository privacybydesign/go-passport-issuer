package openid4vci

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/privacybydesign/irmago/eudi/oauth2"
)

// Storage has the method set of main.TokenStorage; RemoveToken must fail when
// the key is absent, which is what makes codes single-use.
type Storage interface {
	StoreToken(key, value string) error
	RetrieveToken(key string) (string, error)
	RemoveToken(key string) error
}

// Session is what the credential endpoint needs to mint, carried from the
// pre-authorized code to the access token.
type Session struct {
	DateOfBirth time.Time `json:"date_of_birth"`
}

type preAuthorizedCode struct {
	Session Session `json:"session"`
	TxCode  string  `json:"tx_code,omitempty"`
}

func preAuthorizedCodeKey(code string) string { return "openid4vci:pre-authorized-code:" + code }
func accessTokenKey(token string) string      { return "openid4vci:access-token:" + token }

func handleToken(store Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			tokenError(w, "invalid_request")
			return
		}
		// shortcut: only the pre-authorized code grant; authorization_code comes with /authorize.
		if r.PostForm.Get("grant_type") != oauth2.GrantTypePreAuthorizedCode {
			tokenError(w, "unsupported_grant_type")
			return
		}
		code := r.PostForm.Get("pre-authorized_code")
		if code == "" {
			tokenError(w, "invalid_request")
			return
		}

		raw, err := store.RetrieveToken(preAuthorizedCodeKey(code))
		if err != nil {
			tokenError(w, "invalid_grant")
			return
		}
		var grant preAuthorizedCode
		if err := json.Unmarshal([]byte(raw), &grant); err != nil {
			slog.Error("invalid stored pre-authorized code", "error", err)
			tokenError(w, "invalid_grant")
			return
		}

		txCode := r.PostForm.Get("tx_code")
		if (grant.TxCode == "") != (txCode == "") {
			tokenError(w, "invalid_request")
			return
		}
		if subtle.ConstantTimeCompare([]byte(txCode), []byte(grant.TxCode)) != 1 {
			// shortcut: a wrong tx_code burns the code, so guessing is impossible but a typo
			// means a new offer; add an atomic attempt counter if users need retries.
			_ = store.RemoveToken(preAuthorizedCodeKey(code))
			tokenError(w, "invalid_grant")
			return
		}

		// Whoever removes the code first wins; a concurrent second request fails here.
		if err := store.RemoveToken(preAuthorizedCodeKey(code)); err != nil {
			tokenError(w, "invalid_grant")
			return
		}

		token := rand.Text()
		session, err := json.Marshal(grant.Session)
		if err == nil {
			err = store.StoreToken(accessTokenKey(token), string(session))
		}
		if err != nil {
			slog.Error("failed to store access token", "error", err)
			w.Header().Set("Cache-Control", "no-store")
			writeJson(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		writeJson(w, http.StatusOK, map[string]string{"access_token": token, "token_type": "Bearer"})
	}
}

func tokenError(w http.ResponseWriter, code string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJson(w, http.StatusBadRequest, map[string]string{"error": code})
}

func writeJson(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
