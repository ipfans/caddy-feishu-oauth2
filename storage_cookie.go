package feishu_oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// CookieStorage implements SessionStorage using HTTP cookies
type CookieStorage struct {
	config         *StorageConfig
	sessionManager *SessionManager
}

// NewCookieStorage creates a new CookieStorage
func NewCookieStorage(config *StorageConfig) *CookieStorage {
	return &CookieStorage{
		config:         config,
		sessionManager: config.SessionManager,
	}
}

// SaveSession saves a session to an HTTP cookie
func (cs *CookieStorage) SaveSession(ctx context.Context, session *Session, w http.ResponseWriter) error {
	if session == nil {
		return errors.New("session cannot be nil")
	}

	// Encrypt the session
	encrypted, err := cs.sessionManager.EncryptSession(session)
	if err != nil {
		return fmt.Errorf("failed to encrypt session: %w", err)
	}

	// Create signature
	signature := cs.sessionManager.SignSession(session.ID, session.ExpiresAt)

	// Create cookie with encrypted session data
	cookie := &http.Cookie{
		Name:     cs.config.CookieName,
		Value:    encrypted,
		Path:     cs.config.CookiePath,
		Domain:   cs.config.CookieDomain,
		Expires:  session.ExpiresAt,
		MaxAge:   int(time.Until(session.ExpiresAt).Seconds()),
		Secure:   cs.config.CookieSecure,
		HttpOnly: cs.config.CookieHTTPOnly,
		SameSite: cs.config.CookieSameSite,
	}

	// Create signature cookie
	signatureCookie := &http.Cookie{
		Name:     cs.config.CookieName + "_sig",
		Value:    signature,
		Path:     cs.config.CookiePath,
		Domain:   cs.config.CookieDomain,
		Expires:  session.ExpiresAt,
		MaxAge:   int(time.Until(session.ExpiresAt).Seconds()),
		Secure:   cs.config.CookieSecure,
		HttpOnly: cs.config.CookieHTTPOnly,
		SameSite: cs.config.CookieSameSite,
	}

	http.SetCookie(w, cookie)
	http.SetCookie(w, signatureCookie)

	return nil
}

// GetSession retrieves a session from HTTP cookie
func (cs *CookieStorage) GetSession(ctx context.Context, r *http.Request) (*Session, error) {
	// Get session cookie
	cookie, err := r.Cookie(cs.config.CookieName)
	if err != nil {
		if err == http.ErrNoCookie {
			return nil, errors.New("no session cookie found")
		}
		return nil, fmt.Errorf("failed to get cookie: %w", err)
	}

	// Get signature cookie
	signatureCookie, err := r.Cookie(cs.config.CookieName + "_sig")
	if err != nil {
		return nil, errors.New("no signature cookie found")
	}

	// Decrypt session
	session, err := cs.sessionManager.DecryptSession(cookie.Value)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session: %w", err)
	}

	// Verify signature
	valid, err := cs.sessionManager.VerifySession(session.ID, session.ExpiresAt, signatureCookie.Value)
	if err != nil {
		return nil, fmt.Errorf("failed to verify signature: %w", err)
	}

	if !valid {
		return nil, errors.New("invalid session signature")
	}

	// Check expiration
	if session.IsExpired() {
		return nil, errors.New("session has expired")
	}

	return session, nil
}

// DeleteSession deletes a session by clearing the cookies
func (cs *CookieStorage) DeleteSession(ctx context.Context, sessionID string, w http.ResponseWriter) error {
	// Create expired cookie to delete it
	cookie := &http.Cookie{
		Name:     cs.config.CookieName,
		Value:    "",
		Path:     cs.config.CookiePath,
		Domain:   cs.config.CookieDomain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   cs.config.CookieSecure,
		HttpOnly: cs.config.CookieHTTPOnly,
		SameSite: cs.config.CookieSameSite,
	}

	signatureCookie := &http.Cookie{
		Name:     cs.config.CookieName + "_sig",
		Value:    "",
		Path:     cs.config.CookiePath,
		Domain:   cs.config.CookieDomain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   cs.config.CookieSecure,
		HttpOnly: cs.config.CookieHTTPOnly,
		SameSite: cs.config.CookieSameSite,
	}

	http.SetCookie(w, cookie)
	http.SetCookie(w, signatureCookie)

	return nil
}

// ValidateSession validates a session without retrieving full data
func (cs *CookieStorage) ValidateSession(ctx context.Context, r *http.Request) (bool, error) {
	session, err := cs.GetSession(ctx, r)
	if err != nil {
		return false, err
	}

	return session.IsValid(), nil
}

// Close closes the storage (no-op for cookie storage)
func (cs *CookieStorage) Close() error {
	return nil
}
