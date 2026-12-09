package openid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// Minter mints one credential per device key and returns each as the
// CBOR-encoded mdoc IssuerSigned structure (OID4VCI Appendix A.2.4).
type Minter interface {
	Mint(dateOfBirth time.Time, deviceKeys []*ecdsa.PublicKey, now time.Time) ([][]byte, error)
}

const proofTyp = "openid4vci-proof+jwt"

// iat in the future is allowed up to this much, for wallet clock drift.
const proofClockSkew = time.Minute

type credentialRequestBody struct {
	CredentialConfigurationId string `json:"credential_configuration_id"`
	Proofs                    *struct {
		Jwt []string `json:"jwt"`
	} `json:"proofs"`
}

func handleCredential(issuer string, cfg Config, store Storage, minter Minter) http.HandlerFunc {
	maxProofs := max(int(cfg.BatchSize), 1)

	return func(w http.ResponseWriter, r *http.Request) {
		token, session, ok := authenticate(r, store)
		if !ok {
			invalidToken(w)
			return
		}
		jwtProofs, errorCode := readCredentialRequest(r, cfg, maxProofs)
		if errorCode != "" {
			badRequest(w, errorCode)
			return
		}
		now := time.Now()
		keys, nonces, err := verifyProofs(jwtProofs, issuer, now)
		if err != nil {
			slog.Info("rejected key proof", "error", err)
			badRequest(w, "invalid_proof")
			return
		}
		if !consumeNonces(store, nonces) {
			badRequest(w, "invalid_nonce")
			return
		}
		// Removing the token before minting makes it single-use, also under concurrent requests.
		if err := store.RemoveToken(accessTokenKey(token)); err != nil {
			invalidToken(w)
			return
		}

		minted, err := minter.Mint(session.DateOfBirth, keys, now)
		if err != nil {
			slog.Error("failed to mint credentials", "error", err)
			serverError(w)
			return
		}
		writeCredentials(w, minted)
	}
}

// authenticate returns the bearer access token and the session stored for it.
func authenticate(r *http.Request, store Storage) (string, Session, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return "", Session{}, false
	}
	raw, err := store.RetrieveToken(accessTokenKey(token))
	if err != nil {
		return "", Session{}, false
	}
	var session Session
	if err := json.Unmarshal([]byte(raw), &session); err != nil {
		slog.Error("invalid stored access token session", "error", err)
		return "", Session{}, false
	}
	return token, session, true
}

// readCredentialRequest returns the jwt proofs, or the OID4VCI §8.3.1.2 error code.
func readCredentialRequest(r *http.Request, cfg Config, maxProofs int) ([]string, string) {
	var req credentialRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CredentialConfigurationId == "" {
		return nil, "invalid_credential_request"
	}
	if _, ok := cfg.CredentialConfigurations[req.CredentialConfigurationId]; !ok {
		return nil, "unknown_credential_configuration"
	}
	if req.Proofs == nil || len(req.Proofs.Jwt) == 0 || len(req.Proofs.Jwt) > maxProofs {
		return nil, "invalid_proof"
	}
	return req.Proofs.Jwt, ""
}

// verifyProofs returns one device key per proof and the distinct nonces they use.
func verifyProofs(jwtProofs []string, issuer string, now time.Time) ([]*ecdsa.PublicKey, []string, error) {
	keys := make([]*ecdsa.PublicKey, 0, len(jwtProofs))
	var nonces []string
	seenKeys := map[string]bool{}
	for _, p := range jwtProofs {
		key, nonce, err := verifyProof(p, issuer, now)
		if err != nil {
			return nil, nil, err
		}
		// One key per credential, so the batch stays unlinkable.
		point, _ := key.Bytes()
		if seenKeys[string(point)] {
			return nil, nil, errors.New("proofs reuse a device key")
		}
		seenKeys[string(point)] = true
		keys = append(keys, key)
		if !slices.Contains(nonces, nonce) {
			nonces = append(nonces, nonce)
		}
	}
	return keys, nonces, nil
}

// consumeNonces removes each nonce; it fails if one was unknown or already used.
func consumeNonces(store Storage, nonces []string) bool {
	for _, nonce := range nonces {
		if err := store.RemoveToken(nonceKey(nonce)); err != nil {
			return false
		}
	}
	return true
}

func writeCredentials(w http.ResponseWriter, minted [][]byte) {
	credentials := make([]map[string]string, len(minted))
	for i, c := range minted {
		credentials[i] = map[string]string{"credential": base64.RawURLEncoding.EncodeToString(c)}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJson(w, http.StatusOK, map[string]any{"credentials": credentials})
}

// verifyProof checks a jwt key proof (OID4VCI Appendix F.1) and returns the
// P-256 key from its jwk header and its nonce.
func verifyProof(proof, issuer string, now time.Time) (*ecdsa.PublicKey, string, error) {
	msg, err := jws.ParseString(proof)
	if err != nil {
		return nil, "", err
	}
	if len(msg.Signatures()) != 1 {
		return nil, "", errors.New("proof must have one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != proofTyp {
		return nil, "", errors.New("proof typ must be " + proofTyp)
	}
	if alg, _ := headers.Algorithm(); alg != jwa.ES256() {
		return nil, "", errors.New("proof alg must be ES256")
	}
	headerKey, ok := headers.JWK()
	if !ok {
		return nil, "", errors.New("proof must carry its key in the jwk header")
	}
	key, err := jwk.Export[*ecdsa.PublicKey](headerKey)
	if err != nil {
		return nil, "", err
	}
	if key.Curve != elliptic.P256() {
		return nil, "", errors.New("proof key must be P-256")
	}

	claims, err := jwt.ParseString(proof,
		jwt.WithKey(jwa.ES256(), key),
		jwt.WithAudience(issuer),
		jwt.WithRequiredClaim(jwt.IssuedAtKey),
		jwt.WithAcceptableSkew(proofClockSkew),
		jwt.WithClock(jwt.ClockFunc(func() time.Time { return now })),
	)
	if err != nil {
		return nil, "", err
	}
	nonce, err := jwt.Get[string](claims, "nonce")
	if err != nil || nonce == "" {
		return nil, "", errors.New("proof must carry a nonce")
	}
	return key, nonce, nil
}

func invalidToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	w.Header().Set("Cache-Control", "no-store")
	writeJson(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}
