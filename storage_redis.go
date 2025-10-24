package feishu_oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisStorage implements SessionStorage using Redis
type RedisStorage struct {
	config         *StorageConfig
	sessionManager *SessionManager
	client         *redis.Client
	keyPrefix      string
}

// NewRedisStorage creates a new RedisStorage
func NewRedisStorage(config *StorageConfig) (*RedisStorage, error) {
	// Parse Redis URL
	opts, err := redis.ParseURL(config.RedisURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Redis URL: %w", err)
	}

	// Set pool size
	opts.PoolSize = config.RedisPoolSize

	// Create Redis client
	client := redis.NewClient(opts)

	// Test connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	return &RedisStorage{
		config:         config,
		sessionManager: config.SessionManager,
		client:         client,
		keyPrefix:      "feishu_sso:",
	}, nil
}

// SaveSession saves a session to Redis
func (rs *RedisStorage) SaveSession(ctx context.Context, session *Session, w http.ResponseWriter) error {
	if session == nil {
		return errors.New("session cannot be nil")
	}

	// Serialize session to JSON
	jsonData, err := session.ToJSON()
	if err != nil {
		return fmt.Errorf("failed to serialize session: %w", err)
	}

	// Encrypt the session data
	encrypted, err := rs.sessionManager.EncryptSession(session)
	if err != nil {
		return fmt.Errorf("failed to encrypt session: %w", err)
	}

	// Store in Redis with TTL
	key := rs.getSessionKey(session.ID)
	ttl := time.Until(session.ExpiresAt)
	if ttl <= 0 {
		return errors.New("session already expired")
	}

	if err := rs.client.Set(ctx, key, encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("failed to save session to Redis: %w", err)
	}

	// Also store raw JSON for easier debugging (optional, can be removed in production)
	debugKey := rs.getSessionKey(session.ID + ":debug")
	rs.client.Set(ctx, debugKey, string(jsonData), ttl)

	// Set a minimal cookie with just session ID
	cookie := &http.Cookie{
		Name:     rs.config.CookieName,
		Value:    session.ID,
		Path:     rs.config.CookiePath,
		Domain:   rs.config.CookieDomain,
		Expires:  session.ExpiresAt,
		MaxAge:   int(ttl.Seconds()),
		Secure:   rs.config.CookieSecure,
		HttpOnly: rs.config.CookieHTTPOnly,
		SameSite: rs.config.CookieSameSite,
	}

	http.SetCookie(w, cookie)

	return nil
}

// GetSession retrieves a session from Redis
func (rs *RedisStorage) GetSession(ctx context.Context, r *http.Request) (*Session, error) {
	// Get session ID from cookie
	cookie, err := r.Cookie(rs.config.CookieName)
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

	// Retrieve from Redis
	key := rs.getSessionKey(sessionID)
	encrypted, err := rs.client.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, errors.New("session not found in Redis")
		}
		return nil, fmt.Errorf("failed to get session from Redis: %w", err)
	}

	// Decrypt session
	session, err := rs.sessionManager.DecryptSession(encrypted)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session: %w", err)
	}

	// Check expiration
	if session.IsExpired() {
		// Delete expired session
		rs.client.Del(ctx, key)
		return nil, errors.New("session has expired")
	}

	return session, nil
}

// DeleteSession deletes a session from Redis
func (rs *RedisStorage) DeleteSession(ctx context.Context, sessionID string, w http.ResponseWriter) error {
	// Delete from Redis if session ID is provided
	if sessionID != "" {
		key := rs.getSessionKey(sessionID)
		debugKey := rs.getSessionKey(sessionID + ":debug")
		rs.client.Del(ctx, key, debugKey)
	}

	// Clear cookie
	cookie := &http.Cookie{
		Name:     rs.config.CookieName,
		Value:    "",
		Path:     rs.config.CookiePath,
		Domain:   rs.config.CookieDomain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   rs.config.CookieSecure,
		HttpOnly: rs.config.CookieHTTPOnly,
		SameSite: rs.config.CookieSameSite,
	}

	http.SetCookie(w, cookie)

	return nil
}

// ValidateSession validates a session without retrieving full data
func (rs *RedisStorage) ValidateSession(ctx context.Context, r *http.Request) (bool, error) {
	session, err := rs.GetSession(ctx, r)
	if err != nil {
		return false, err
	}

	return session.IsValid(), nil
}

// Close closes the Redis connection
func (rs *RedisStorage) Close() error {
	if rs.client != nil {
		return rs.client.Close()
	}
	return nil
}

// getSessionKey generates a Redis key for a session ID
func (rs *RedisStorage) getSessionKey(sessionID string) string {
	return rs.keyPrefix + sessionID
}

// CleanupExpiredSessions removes expired sessions from Redis (background task)
func (rs *RedisStorage) CleanupExpiredSessions(ctx context.Context) error {
	// Redis automatically handles TTL expiration, so this is mostly a no-op
	// But we can scan for debug keys if needed
	return nil
}
