package feishu_oauth2

import (
	"encoding/json"
	"fmt"
	"time"
)

// Session represents a user authentication session
type Session struct {
	ID           string    `json:"id"`             // Unique session ID
	UserID       string    `json:"user_id"`        // Feishu user ID
	Name         string    `json:"name"`           // User name
	Email        string    `json:"email"`          // User email
	Avatar       string    `json:"avatar"`         // User avatar URL
	AccessToken  string    `json:"access_token"`   // Feishu access token (encrypted)
	RefreshToken string    `json:"refresh_token"`  // Feishu refresh token (encrypted)
	ExpiresAt    time.Time `json:"expires_at"`     // Session expiration time
	CreatedAt    time.Time `json:"created_at"`     // Session creation time
	UpdatedAt    time.Time `json:"updated_at"`     // Last update time
}

// NewSession creates a new session with generated ID
func NewSession(userID, name, email, avatar, accessToken, refreshToken string, duration time.Duration) (*Session, error) {
	sessionID, err := GenerateRandomString(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	now := time.Now()
	return &Session{
		ID:           sessionID,
		UserID:       userID,
		Name:         name,
		Email:        email,
		Avatar:       avatar,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    now.Add(duration),
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

// IsValid checks if the session is still valid (not expired)
func (s *Session) IsValid() bool {
	return time.Now().Before(s.ExpiresAt)
}

// IsExpired checks if the session has expired
func (s *Session) IsExpired() bool {
	return !s.IsValid()
}

// Renew extends the session expiration time
func (s *Session) Renew(duration time.Duration) {
	s.ExpiresAt = time.Now().Add(duration)
	s.UpdatedAt = time.Now()
}

// ToJSON serializes session to JSON
func (s *Session) ToJSON() ([]byte, error) {
	return json.Marshal(s)
}

// FromJSON deserializes session from JSON
func FromJSON(data []byte) (*Session, error) {
	var session Session
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}
	return &session, nil
}

// SessionManager manages session lifecycle
type SessionManager struct {
	crypto   *CryptoManager
	duration time.Duration
}

// NewSessionManager creates a new SessionManager
func NewSessionManager(crypto *CryptoManager, duration time.Duration) *SessionManager {
	if duration == 0 {
		duration = 24 * time.Hour // Default 24 hours
	}

	return &SessionManager{
		crypto:   crypto,
		duration: duration,
	}
}

// CreateSession creates a new encrypted session
func (sm *SessionManager) CreateSession(userID, name, email, avatar, accessToken, refreshToken string) (*Session, error) {
	session, err := NewSession(userID, name, email, avatar, accessToken, refreshToken, sm.duration)
	if err != nil {
		return nil, err
	}

	return session, nil
}

// EncryptSession encrypts a session for storage
func (sm *SessionManager) EncryptSession(session *Session) (string, error) {
	// Serialize session to JSON
	jsonData, err := session.ToJSON()
	if err != nil {
		return "", fmt.Errorf("failed to serialize session: %w", err)
	}

	// Encrypt the JSON data
	encrypted, err := sm.crypto.Encrypt(jsonData)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt session: %w", err)
	}

	return encrypted, nil
}

// DecryptSession decrypts a session from storage
func (sm *SessionManager) DecryptSession(encrypted string) (*Session, error) {
	// Decrypt the data
	jsonData, err := sm.crypto.Decrypt(encrypted)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session: %w", err)
	}

	// Deserialize from JSON
	session, err := FromJSON(jsonData)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize session: %w", err)
	}

	return session, nil
}

// SignSession creates a signature for session data
func (sm *SessionManager) SignSession(sessionID string, expiresAt time.Time) string {
	data := fmt.Sprintf("%s|%d", sessionID, expiresAt.Unix())
	return sm.crypto.Sign([]byte(data))
}

// VerifySession verifies a session signature
func (sm *SessionManager) VerifySession(sessionID string, expiresAt time.Time, signature string) (bool, error) {
	data := fmt.Sprintf("%s|%d", sessionID, expiresAt.Unix())
	return sm.crypto.Verify([]byte(data), signature)
}

// RenewSession extends session expiration
func (sm *SessionManager) RenewSession(session *Session) {
	session.Renew(sm.duration)
}
