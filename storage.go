package feishu_oauth2

import (
	"context"
	"net/http"
	"time"
)

// StorageMode defines the session storage mode
type StorageMode string

const (
	// StorageModeCookie stores session data only in cookies
	StorageModeCookie StorageMode = "cookie"

	// StorageModeRedis stores session data only in Redis
	StorageModeRedis StorageMode = "redis"

	// StorageModeHybrid stores session data in both cookie and Redis
	StorageModeHybrid StorageMode = "hybrid"
)

// SessionStorage defines the interface for session storage backends
type SessionStorage interface {
	// SaveSession saves a session to storage
	SaveSession(ctx context.Context, session *Session, w http.ResponseWriter) error

	// GetSession retrieves a session from storage
	GetSession(ctx context.Context, r *http.Request) (*Session, error)

	// DeleteSession deletes a session from storage
	DeleteSession(ctx context.Context, sessionID string, w http.ResponseWriter) error

	// ValidateSession validates a session without retrieving full data
	ValidateSession(ctx context.Context, r *http.Request) (bool, error)

	// Close closes the storage connection
	Close() error
}

// StorageConfig defines configuration for session storage
type StorageConfig struct {
	Mode            StorageMode
	CookieName      string
	CookieDomain    string
	CookiePath      string
	CookieSecure    bool
	CookieHTTPOnly  bool
	CookieSameSite  http.SameSite
	CookieExpiration time.Duration
	RedisURL        string
	RedisPoolSize   int
	SessionManager  *SessionManager
}

// DefaultStorageConfig returns default storage configuration
func DefaultStorageConfig(sessionManager *SessionManager) *StorageConfig {
	return &StorageConfig{
		Mode:             StorageModeCookie,
		CookieName:       "feishu_sso",
		CookieDomain:     "",
		CookiePath:       "/",
		CookieSecure:     true,
		CookieHTTPOnly:   true,
		CookieSameSite:   http.SameSiteLaxMode,
		CookieExpiration: 24 * time.Hour,
		RedisURL:         "",
		RedisPoolSize:    10,
		SessionManager:   sessionManager,
	}
}

// NewSessionStorage creates a new SessionStorage based on the configuration
func NewSessionStorage(config *StorageConfig) (SessionStorage, error) {
	switch config.Mode {
	case StorageModeCookie:
		return NewCookieStorage(config), nil
	case StorageModeRedis:
		return NewRedisStorage(config)
	case StorageModeHybrid:
		return NewHybridStorage(config)
	default:
		return NewCookieStorage(config), nil
	}
}
