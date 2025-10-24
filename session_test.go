package feishu_oauth2

import (
	"testing"
	"time"
)

func TestNewSession(t *testing.T) {
	tests := []struct {
		name         string
		userID       string
		userName     string
		email        string
		avatar       string
		accessToken  string
		refreshToken string
		duration     time.Duration
	}{
		{
			name:         "valid session",
			userID:       "user123",
			userName:     "Test User",
			email:        "test@example.com",
			avatar:       "https://example.com/avatar.jpg",
			accessToken:  "access_token_123",
			refreshToken: "refresh_token_123",
			duration:     24 * time.Hour,
		},
		{
			name:         "minimal session",
			userID:       "user456",
			userName:     "",
			email:        "",
			avatar:       "",
			accessToken:  "",
			refreshToken: "",
			duration:     1 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, err := NewSession(
				tt.userID,
				tt.userName,
				tt.email,
				tt.avatar,
				tt.accessToken,
				tt.refreshToken,
				tt.duration,
			)

			if err != nil {
				t.Fatalf("NewSession() error = %v", err)
			}

			if session == nil {
				t.Fatal("NewSession() returned nil")
			}

			// Check fields
			if session.UserID != tt.userID {
				t.Errorf("UserID = %v, want %v", session.UserID, tt.userID)
			}
			if session.Name != tt.userName {
				t.Errorf("Name = %v, want %v", session.Name, tt.userName)
			}
			if session.Email != tt.email {
				t.Errorf("Email = %v, want %v", session.Email, tt.email)
			}
			if session.Avatar != tt.avatar {
				t.Errorf("Avatar = %v, want %v", session.Avatar, tt.avatar)
			}
			if session.AccessToken != tt.accessToken {
				t.Errorf("AccessToken = %v, want %v", session.AccessToken, tt.accessToken)
			}
			if session.RefreshToken != tt.refreshToken {
				t.Errorf("RefreshToken = %v, want %v", session.RefreshToken, tt.refreshToken)
			}

			// Check session ID is not empty
			if session.ID == "" {
				t.Error("Session ID is empty")
			}

			// Check timestamps
			now := time.Now()
			if session.CreatedAt.After(now) {
				t.Error("CreatedAt is in the future")
			}
			if session.UpdatedAt.After(now) {
				t.Error("UpdatedAt is in the future")
			}

			// Check expiration
			expectedExpiry := session.CreatedAt.Add(tt.duration)
			if !session.ExpiresAt.Equal(expectedExpiry) {
				t.Errorf("ExpiresAt = %v, want approximately %v", session.ExpiresAt, expectedExpiry)
			}

			// Check that session is valid
			if !session.IsValid() {
				t.Error("New session should be valid")
			}
		})
	}
}

func TestSession_IsValid(t *testing.T) {
	tests := []struct {
		name     string
		duration time.Duration
		want     bool
	}{
		{
			name:     "valid session - 1 hour",
			duration: 1 * time.Hour,
			want:     true,
		},
		{
			name:     "valid session - 24 hours",
			duration: 24 * time.Hour,
			want:     true,
		},
		{
			name:     "expired session",
			duration: -1 * time.Hour,
			want:     false,
		},
		{
			name:     "just expired",
			duration: -1 * time.Millisecond,
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, err := NewSession("user123", "Test", "test@example.com", "", "", "", tt.duration)
			if err != nil {
				t.Fatalf("NewSession() error = %v", err)
			}

			if got := session.IsValid(); got != tt.want {
				t.Errorf("IsValid() = %v, want %v", got, tt.want)
			}

			// IsExpired should be the opposite
			if got := session.IsExpired(); got == tt.want {
				t.Errorf("IsExpired() = %v, want %v", got, !tt.want)
			}
		})
	}
}

func TestSession_Renew(t *testing.T) {
	// Create an expired session
	session, err := NewSession("user123", "Test", "test@example.com", "", "", "", -1*time.Hour)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}

	if !session.IsExpired() {
		t.Fatal("Session should be expired")
	}

	originalExpiresAt := session.ExpiresAt
	originalUpdatedAt := session.UpdatedAt

	// Wait a tiny bit to ensure timestamp changes
	time.Sleep(10 * time.Millisecond)

	// Renew the session
	newDuration := 24 * time.Hour
	session.Renew(newDuration)

	// Check that session is now valid
	if !session.IsValid() {
		t.Error("Renewed session should be valid")
	}

	// Check that ExpiresAt was updated
	if !session.ExpiresAt.After(originalExpiresAt) {
		t.Error("ExpiresAt should be updated after renewal")
	}

	// Check that UpdatedAt was updated
	if !session.UpdatedAt.After(originalUpdatedAt) {
		t.Error("UpdatedAt should be updated after renewal")
	}

	// Check that expiration is approximately newDuration from now
	expectedExpiry := time.Now().Add(newDuration)
	if session.ExpiresAt.Before(expectedExpiry.Add(-1*time.Second)) ||
		session.ExpiresAt.After(expectedExpiry.Add(1*time.Second)) {
		t.Errorf("ExpiresAt = %v, want approximately %v", session.ExpiresAt, expectedExpiry)
	}
}

func TestSession_ToJSON_FromJSON(t *testing.T) {
	original, err := NewSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token_123",
		"refresh_token_123",
		24*time.Hour,
	)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}

	// Serialize to JSON
	jsonData, err := original.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON() error = %v", err)
	}

	if len(jsonData) == 0 {
		t.Error("ToJSON() returned empty data")
	}

	// Deserialize from JSON
	restored, err := FromJSON(jsonData)
	if err != nil {
		t.Fatalf("FromJSON() error = %v", err)
	}

	// Compare fields
	if restored.ID != original.ID {
		t.Errorf("ID = %v, want %v", restored.ID, original.ID)
	}
	if restored.UserID != original.UserID {
		t.Errorf("UserID = %v, want %v", restored.UserID, original.UserID)
	}
	if restored.Name != original.Name {
		t.Errorf("Name = %v, want %v", restored.Name, original.Name)
	}
	if restored.Email != original.Email {
		t.Errorf("Email = %v, want %v", restored.Email, original.Email)
	}
	if restored.Avatar != original.Avatar {
		t.Errorf("Avatar = %v, want %v", restored.Avatar, original.Avatar)
	}
	if restored.AccessToken != original.AccessToken {
		t.Errorf("AccessToken = %v, want %v", restored.AccessToken, original.AccessToken)
	}
	if restored.RefreshToken != original.RefreshToken {
		t.Errorf("RefreshToken = %v, want %v", restored.RefreshToken, original.RefreshToken)
	}

	// Compare timestamps (with some tolerance for rounding)
	if !restored.ExpiresAt.Equal(original.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", restored.ExpiresAt, original.ExpiresAt)
	}
	if !restored.CreatedAt.Equal(original.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", restored.CreatedAt, original.CreatedAt)
	}
	if !restored.UpdatedAt.Equal(original.UpdatedAt) {
		t.Errorf("UpdatedAt = %v, want %v", restored.UpdatedAt, original.UpdatedAt)
	}
}

func TestFromJSON_InvalidData(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty data",
			data: []byte{},
		},
		{
			name: "invalid JSON",
			data: []byte("not valid json"),
		},
		// Note: {"wrong": "structure"} is valid JSON, just produces empty Session fields
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromJSON(tt.data)
			if err == nil {
				t.Error("FromJSON() expected error but got none")
			}
		})
	}
}

func TestFromJSON_WrongStructure(t *testing.T) {
	// Wrong JSON structure decodes without error but produces empty fields
	data := []byte(`{"wrong": "structure"}`)
	session, err := FromJSON(data)
	if err != nil {
		t.Fatalf("FromJSON() error = %v", err)
	}

	// Fields should be empty/zero values
	if session.ID != "" || session.UserID != "" {
		t.Error("Session from wrong JSON structure should have empty fields")
	}
}

func TestNewSessionManager(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	tests := []struct {
		name     string
		duration time.Duration
		want     time.Duration
	}{
		{
			name:     "explicit duration",
			duration: 12 * time.Hour,
			want:     12 * time.Hour,
		},
		{
			name:     "default duration",
			duration: 0,
			want:     24 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sm := NewSessionManager(crypto, tt.duration)
			if sm == nil {
				t.Fatal("NewSessionManager() returned nil")
			}
			if sm.duration != tt.want {
				t.Errorf("duration = %v, want %v", sm.duration, tt.want)
			}
		})
	}
}

func TestSessionManager_CreateSession(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewSessionManager(crypto, 24*time.Hour)

	session, err := sm.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token",
		"refresh_token",
	)

	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	if session == nil {
		t.Fatal("CreateSession() returned nil")
	}

	if session.UserID != "user123" {
		t.Errorf("UserID = %v, want user123", session.UserID)
	}

	if !session.IsValid() {
		t.Error("Created session should be valid")
	}
}

func TestSessionManager_EncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewSessionManager(crypto, 24*time.Hour)

	original, err := sm.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token",
		"refresh_token",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Encrypt
	encrypted, err := sm.EncryptSession(original)
	if err != nil {
		t.Fatalf("EncryptSession() error = %v", err)
	}

	if encrypted == "" {
		t.Error("EncryptSession() returned empty string")
	}

	// Decrypt
	decrypted, err := sm.DecryptSession(encrypted)
	if err != nil {
		t.Fatalf("DecryptSession() error = %v", err)
	}

	// Compare
	if decrypted.ID != original.ID {
		t.Errorf("ID = %v, want %v", decrypted.ID, original.ID)
	}
	if decrypted.UserID != original.UserID {
		t.Errorf("UserID = %v, want %v", decrypted.UserID, original.UserID)
	}
	if decrypted.Email != original.Email {
		t.Errorf("Email = %v, want %v", decrypted.Email, original.Email)
	}
}

func TestSessionManager_SignVerify(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewSessionManager(crypto, 24*time.Hour)

	sessionID := "session123"
	expiresAt := time.Now().Add(24 * time.Hour)

	// Sign
	signature := sm.SignSession(sessionID, expiresAt)
	if signature == "" {
		t.Error("SignSession() returned empty signature")
	}

	// Verify
	valid, err := sm.VerifySession(sessionID, expiresAt, signature)
	if err != nil {
		t.Fatalf("VerifySession() error = %v", err)
	}
	if !valid {
		t.Error("VerifySession() = false, want true")
	}

	// Verify with wrong session ID
	valid, err = sm.VerifySession("wrong_session", expiresAt, signature)
	if err != nil {
		t.Fatalf("VerifySession() error = %v", err)
	}
	if valid {
		t.Error("VerifySession() with wrong session ID should be false")
	}

	// Verify with wrong expiration
	wrongExpiry := expiresAt.Add(1 * time.Hour)
	valid, err = sm.VerifySession(sessionID, wrongExpiry, signature)
	if err != nil {
		t.Fatalf("VerifySession() error = %v", err)
	}
	if valid {
		t.Error("VerifySession() with wrong expiration should be false")
	}
}

func TestSessionManager_RenewSession(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewSessionManager(crypto, 24*time.Hour)

	// Create an expired session
	session, err := NewSession("user123", "Test", "test@example.com", "", "", "", -1*time.Hour)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}

	if !session.IsExpired() {
		t.Fatal("Session should be expired")
	}

	originalExpiresAt := session.ExpiresAt

	// Renew
	sm.RenewSession(session)

	// Check that session is now valid
	if !session.IsValid() {
		t.Error("Renewed session should be valid")
	}

	// Check that expiration was updated
	if !session.ExpiresAt.After(originalExpiresAt) {
		t.Error("ExpiresAt should be updated after renewal")
	}
}

func BenchmarkNewSession(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _ = NewSession("user123", "Test", "test@example.com", "", "token", "refresh", 24*time.Hour)
	}
}

func BenchmarkSessionToJSON(b *testing.B) {
	session, _ := NewSession("user123", "Test", "test@example.com", "", "token", "refresh", 24*time.Hour)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = session.ToJSON()
	}
}

func BenchmarkSessionFromJSON(b *testing.B) {
	session, _ := NewSession("user123", "Test", "test@example.com", "", "token", "refresh", 24*time.Hour)
	jsonData, _ := session.ToJSON()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = FromJSON(jsonData)
	}
}
