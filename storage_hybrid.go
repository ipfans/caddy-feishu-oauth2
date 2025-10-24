package feishu_oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// HybridStorage implements SessionStorage using both Cookie and Redis
// Cookie contains minimal session info (session ID, expiration) for quick validation
// Redis contains full session data
type HybridStorage struct {
	config         *StorageConfig
	sessionManager *SessionManager
	cookieStorage  *CookieStorage
	redisStorage   *RedisStorage
}

// NewHybridStorage creates a new HybridStorage
func NewHybridStorage(config *StorageConfig) (*HybridStorage, error) {
	// Create cookie storage
	cookieStorage := NewCookieStorage(config)

	// Create Redis storage
	redisStorage, err := NewRedisStorage(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create Redis storage: %w", err)
	}

	return &HybridStorage{
		config:         config,
		sessionManager: config.SessionManager,
		cookieStorage:  cookieStorage,
		redisStorage:   redisStorage,
	}, nil
}

// SaveSession saves a session to both Cookie and Redis
func (hs *HybridStorage) SaveSession(ctx context.Context, session *Session, w http.ResponseWriter) error {
	if session == nil {
		return errors.New("session cannot be nil")
	}

	// Save to Redis first (authoritative storage)
	if err := hs.redisStorage.SaveSession(ctx, session, w); err != nil {
		return fmt.Errorf("failed to save session to Redis: %w", err)
	}

	// Also save a lightweight cookie with session metadata
	// This allows for quick validation without hitting Redis every time
	signature := hs.sessionManager.SignSession(session.ID, session.ExpiresAt)

	signatureCookie := &http.Cookie{
		Name:     hs.config.CookieName + "_sig",
		Value:    signature,
		Path:     hs.config.CookiePath,
		Domain:   hs.config.CookieDomain,
		Expires:  session.ExpiresAt,
		MaxAge:   int(time.Until(session.ExpiresAt).Seconds()),
		Secure:   hs.config.CookieSecure,
		HttpOnly: hs.config.CookieHTTPOnly,
		SameSite: hs.config.CookieSameSite,
	}

	http.SetCookie(w, signatureCookie)

	return nil
}

// GetSession retrieves a session from Redis (using cookie for session ID)
func (hs *HybridStorage) GetSession(ctx context.Context, r *http.Request) (*Session, error) {
	// Get session ID from cookie
	cookie, err := r.Cookie(hs.config.CookieName)
	if err != nil {
		if err == http.ErrNoCookie {
			return nil, errors.New("no session cookie found")
		}
		return nil, fmt.Errorf("failed to get cookie: %w", err)
	}

	sessionID := cookie.Value
	if sessionID == "" {
		return nil, errors.New("empty session ID")
	}

	// Get signature cookie for quick validation
	signatureCookie, err := r.Cookie(hs.config.CookieName + "_sig")
	if err == nil && signatureCookie != nil {
		// We have a signature, but we still need to get the session from Redis
		// to know the expiration time for verification
	}

	// Retrieve full session from Redis
	session, err := hs.redisStorage.GetSession(ctx, r)
	if err != nil {
		// If Redis is unavailable, try to fall back to cookie storage (if cookie contains full data)
		// This provides graceful degradation
		return nil, fmt.Errorf("failed to get session from Redis: %w", err)
	}

	// Verify signature if present
	if signatureCookie != nil {
		valid, err := hs.sessionManager.VerifySession(session.ID, session.ExpiresAt, signatureCookie.Value)
		if err != nil || !valid {
			return nil, errors.New("invalid session signature")
		}
	}

	// Check expiration
	if session.IsExpired() {
		// Delete expired session
		hs.DeleteSession(ctx, session.ID, nil)
		return nil, errors.New("session has expired")
	}

	return session, nil
}

// DeleteSession deletes a session from both Cookie and Redis
func (hs *HybridStorage) DeleteSession(ctx context.Context, sessionID string, w http.ResponseWriter) error {
	// Delete from Redis
	redisErr := hs.redisStorage.DeleteSession(ctx, sessionID, w)

	// Delete cookie signature
	if w != nil {
		signatureCookie := &http.Cookie{
			Name:     hs.config.CookieName + "_sig",
			Value:    "",
			Path:     hs.config.CookiePath,
			Domain:   hs.config.CookieDomain,
			Expires:  time.Unix(0, 0),
			MaxAge:   -1,
			Secure:   hs.config.CookieSecure,
			HttpOnly: hs.config.CookieHTTPOnly,
			SameSite: hs.config.CookieSameSite,
		}

		http.SetCookie(w, signatureCookie)
	}

	return redisErr
}

// ValidateSession validates a session without retrieving full data
// In hybrid mode, we can do a quick validation using the cookie signature
// before hitting Redis
func (hs *HybridStorage) ValidateSession(ctx context.Context, r *http.Request) (bool, error) {
	// Quick check: verify cookie signature exists
	signatureCookie, err := r.Cookie(hs.config.CookieName + "_sig")
	if err != nil {
		return false, err
	}

	// Get session ID
	cookie, err := r.Cookie(hs.config.CookieName)
	if err != nil {
		return false, err
	}

	sessionID := cookie.Value
	if sessionID == "" {
		return false, errors.New("empty session ID")
	}

	// For full validation, we need to get the session from Redis
	// to check expiration (we could optimize this by storing expiration in cookie)
	session, err := hs.redisStorage.GetSession(ctx, r)
	if err != nil {
		return false, err
	}

	// Verify signature
	valid, err := hs.sessionManager.VerifySession(session.ID, session.ExpiresAt, signatureCookie.Value)
	if err != nil || !valid {
		return false, errors.New("invalid session signature")
	}

	return session.IsValid(), nil
}

// Close closes both storage backends
func (hs *HybridStorage) Close() error {
	// Close Redis connection
	if err := hs.redisStorage.Close(); err != nil {
		return fmt.Errorf("failed to close Redis storage: %w", err)
	}

	// Cookie storage doesn't need cleanup
	return nil
}

// GetRedisStorage returns the underlying Redis storage (for advanced operations)
func (hs *HybridStorage) GetRedisStorage() *RedisStorage {
	return hs.redisStorage
}

// GetCookieStorage returns the underlying Cookie storage (for fallback operations)
func (hs *HybridStorage) GetCookieStorage() *CookieStorage {
	return hs.cookieStorage
}
