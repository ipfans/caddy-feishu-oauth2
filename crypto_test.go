package feishu_oauth2

import (
	"encoding/base64"
	"testing"
)

func TestNewCryptoManager(t *testing.T) {
	tests := []struct {
		name          string
		encryptionKey []byte
		signingKey    []byte
		wantErr       bool
	}{
		{
			name:          "valid 32-byte encryption key",
			encryptionKey: make([]byte, 32),
			signingKey:    nil,
			wantErr:       false,
		},
		{
			name:          "valid encryption and signing keys",
			encryptionKey: make([]byte, 32),
			signingKey:    make([]byte, 32),
			wantErr:       false,
		},
		{
			name:          "invalid encryption key - too short",
			encryptionKey: make([]byte, 16),
			signingKey:    nil,
			wantErr:       true,
		},
		{
			name:          "invalid encryption key - too long",
			encryptionKey: make([]byte, 64),
			signingKey:    nil,
			wantErr:       true,
		},
		{
			name:          "empty encryption key",
			encryptionKey: []byte{},
			signingKey:    nil,
			wantErr:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cm, err := NewCryptoManager(tt.encryptionKey, tt.signingKey)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewCryptoManager() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && cm == nil {
				t.Error("NewCryptoManager() returned nil without error")
			}
		})
	}
}

func TestCryptoManager_Encrypt_Decrypt(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	cm, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager: %v", err)
	}

	tests := []struct {
		name      string
		plaintext []byte
	}{
		{
			name:      "empty data",
			plaintext: []byte{},
		},
		{
			name:      "short text",
			plaintext: []byte("hello"),
		},
		{
			name:      "long text",
			plaintext: []byte("This is a very long text that should be encrypted and decrypted successfully. It contains multiple sentences and various characters: !@#$%^&*()"),
		},
		{
			name:      "binary data",
			plaintext: []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD},
		},
		{
			name:      "unicode text",
			plaintext: []byte("你好世界 🌍 Hello World"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encrypt
			encrypted, err := cm.Encrypt(tt.plaintext)
			if err != nil {
				t.Fatalf("Encrypt() error = %v", err)
			}

			// Check that encrypted is base64 encoded
			if _, err := base64.URLEncoding.DecodeString(encrypted); err != nil {
				t.Errorf("Encrypted data is not valid base64: %v", err)
			}

			// Decrypt
			decrypted, err := cm.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt() error = %v", err)
			}

			// Compare
			if string(decrypted) != string(tt.plaintext) {
				t.Errorf("Decrypt() = %v, want %v", string(decrypted), string(tt.plaintext))
			}
		})
	}
}

func TestCryptoManager_Decrypt_InvalidData(t *testing.T) {
	key := make([]byte, 32)
	cm, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager: %v", err)
	}

	tests := []struct {
		name       string
		ciphertext string
	}{
		{
			name:       "invalid base64",
			ciphertext: "not-valid-base64!@#$",
		},
		{
			name:       "valid base64 but too short",
			ciphertext: base64.URLEncoding.EncodeToString([]byte("short")),
		},
		{
			name:       "empty string",
			ciphertext: "",
		},
		{
			name:       "corrupted data",
			ciphertext: base64.URLEncoding.EncodeToString(make([]byte, 100)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cm.Decrypt(tt.ciphertext)
			if err == nil {
				t.Error("Decrypt() expected error but got none")
			}
		})
	}
}

func TestCryptoManager_Sign_Verify(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	cm, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager: %v", err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty data",
			data: []byte{},
		},
		{
			name: "short text",
			data: []byte("hello"),
		},
		{
			name: "long text",
			data: []byte("This is a very long text that should be signed and verified successfully"),
		},
		{
			name: "binary data",
			data: []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Sign
			signature := cm.Sign(tt.data)

			// Check that signature is base64 encoded
			if _, err := base64.URLEncoding.DecodeString(signature); err != nil {
				t.Errorf("Signature is not valid base64: %v", err)
			}

			// Verify
			valid, err := cm.Verify(tt.data, signature)
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}

			if !valid {
				t.Error("Verify() = false, want true")
			}
		})
	}
}

func TestCryptoManager_Verify_InvalidSignature(t *testing.T) {
	key := make([]byte, 32)
	cm, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager: %v", err)
	}

	data := []byte("test data")
	correctSignature := cm.Sign(data)

	tests := []struct {
		name      string
		data      []byte
		signature string
		wantValid bool
		wantErr   bool
	}{
		{
			name:      "correct signature",
			data:      data,
			signature: correctSignature,
			wantValid: true,
			wantErr:   false,
		},
		{
			name:      "wrong data",
			data:      []byte("different data"),
			signature: correctSignature,
			wantValid: false,
			wantErr:   false,
		},
		{
			name:      "invalid base64 signature",
			data:      data,
			signature: "not-valid-base64!@#$",
			wantValid: false,
			wantErr:   true,
		},
		{
			name:      "empty signature",
			data:      data,
			signature: "",
			wantValid: false,
			wantErr:   false, // Empty string decodes to empty bytes, no error
		},
		{
			name:      "corrupted signature",
			data:      data,
			signature: base64.URLEncoding.EncodeToString([]byte("corrupted")),
			wantValid: false,
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			valid, err := cm.Verify(tt.data, tt.signature)
			if (err != nil) != tt.wantErr {
				t.Errorf("Verify() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if valid != tt.wantValid {
				t.Errorf("Verify() = %v, want %v", valid, tt.wantValid)
			}
		})
	}
}

func TestCryptoManager_DifferentKeys(t *testing.T) {
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	for i := range key2 {
		key2[i] = byte(i + 1) // Different key
	}

	cm1, err := NewCryptoManager(key1, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager 1: %v", err)
	}

	cm2, err := NewCryptoManager(key2, nil)
	if err != nil {
		t.Fatalf("Failed to create CryptoManager 2: %v", err)
	}

	plaintext := []byte("sensitive data")

	// Encrypt with key1
	encrypted, err := cm1.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	// Try to decrypt with key2 (should fail)
	_, err = cm2.Decrypt(encrypted)
	if err == nil {
		t.Error("Decrypt() with different key should fail but succeeded")
	}

	// Sign with key1
	signature := cm1.Sign(plaintext)

	// Try to verify with key2 (should fail)
	valid, _ := cm2.Verify(plaintext, signature)
	if valid {
		t.Error("Verify() with different key should fail but succeeded")
	}
}

func TestGenerateRandomKey(t *testing.T) {
	tests := []struct {
		name   string
		length int
	}{
		{"16 bytes", 16},
		{"32 bytes", 32},
		{"64 bytes", 64},
		{"1 byte", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateRandomKey(tt.length)
			if err != nil {
				t.Fatalf("GenerateRandomKey() error = %v", err)
			}
			if len(key) != tt.length {
				t.Errorf("GenerateRandomKey() length = %v, want %v", len(key), tt.length)
			}

			// Generate another key and ensure they're different (with high probability)
			key2, err := GenerateRandomKey(tt.length)
			if err != nil {
				t.Fatalf("GenerateRandomKey() error = %v", err)
			}
			if string(key) == string(key2) {
				t.Error("Two generated keys are identical (extremely unlikely)")
			}
		})
	}
}

func TestGenerateRandomString(t *testing.T) {
	tests := []struct {
		name       string
		byteLength int
	}{
		{"16 bytes", 16},
		{"32 bytes", 32},
		{"64 bytes", 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			str, err := GenerateRandomString(tt.byteLength)
			if err != nil {
				t.Fatalf("GenerateRandomString() error = %v", err)
			}

			// Check that it's valid base64
			decoded, err := base64.URLEncoding.DecodeString(str)
			if err != nil {
				t.Errorf("GenerateRandomString() returned invalid base64: %v", err)
			}

			if len(decoded) != tt.byteLength {
				t.Errorf("GenerateRandomString() decoded length = %v, want %v", len(decoded), tt.byteLength)
			}

			// Generate another string and ensure they're different
			str2, err := GenerateRandomString(tt.byteLength)
			if err != nil {
				t.Fatalf("GenerateRandomString() error = %v", err)
			}
			if str == str2 {
				t.Error("Two generated strings are identical (extremely unlikely)")
			}
		})
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := make([]byte, 32)
	cm, _ := NewCryptoManager(key, nil)
	data := []byte("This is some test data to encrypt")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = cm.Encrypt(data)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	key := make([]byte, 32)
	cm, _ := NewCryptoManager(key, nil)
	data := []byte("This is some test data to encrypt")
	encrypted, _ := cm.Encrypt(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = cm.Decrypt(encrypted)
	}
}

func BenchmarkSign(b *testing.B) {
	key := make([]byte, 32)
	cm, _ := NewCryptoManager(key, nil)
	data := []byte("This is some test data to sign")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cm.Sign(data)
	}
}

func BenchmarkVerify(b *testing.B) {
	key := make([]byte, 32)
	cm, _ := NewCryptoManager(key, nil)
	data := []byte("This is some test data to sign")
	signature := cm.Sign(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = cm.Verify(data, signature)
	}
}
