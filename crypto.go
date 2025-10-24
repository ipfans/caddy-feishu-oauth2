package feishu_oauth2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// CryptoManager handles encryption, decryption, signing and verification for session data
type CryptoManager struct {
	encryptionKey []byte // 32 bytes for AES-256
	signingKey    []byte // Key for HMAC-SHA256
}

// NewCryptoManager creates a new CryptoManager with the given keys
// encryptionKey should be 32 bytes for AES-256
// If signingKey is nil, it will use the encryption key for signing as well
func NewCryptoManager(encryptionKey []byte, signingKey []byte) (*CryptoManager, error) {
	if len(encryptionKey) != 32 {
		return nil, errors.New("encryption key must be 32 bytes for AES-256")
	}

	if signingKey == nil {
		signingKey = encryptionKey
	}

	return &CryptoManager{
		encryptionKey: encryptionKey,
		signingKey:    signingKey,
	}, nil
}

// Encrypt encrypts plaintext using AES-256-GCM
// Returns base64 encoded ciphertext with nonce prepended
func (cm *CryptoManager) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(cm.encryptionKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	// Generate nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt and append to nonce
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)

	// Encode to base64
	return base64.URLEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decrypts base64 encoded ciphertext using AES-256-GCM
func (cm *CryptoManager) Decrypt(ciphertextBase64 string) ([]byte, error) {
	// Decode from base64
	ciphertext, err := base64.URLEncoding.DecodeString(ciphertextBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	block, err := aes.NewCipher(cm.encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	// Extract nonce and ciphertext
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	// Decrypt
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}

	return plaintext, nil
}

// Sign creates HMAC-SHA256 signature for data
// Returns base64 encoded signature
func (cm *CryptoManager) Sign(data []byte) string {
	mac := hmac.New(sha256.New, cm.signingKey)
	mac.Write(data)
	signature := mac.Sum(nil)
	return base64.URLEncoding.EncodeToString(signature)
}

// Verify verifies HMAC-SHA256 signature for data
func (cm *CryptoManager) Verify(data []byte, signatureBase64 string) (bool, error) {
	signature, err := base64.URLEncoding.DecodeString(signatureBase64)
	if err != nil {
		return false, fmt.Errorf("failed to decode signature: %w", err)
	}

	mac := hmac.New(sha256.New, cm.signingKey)
	mac.Write(data)
	expectedSignature := mac.Sum(nil)

	return hmac.Equal(signature, expectedSignature), nil
}

// GenerateRandomKey generates a random key of specified length
func GenerateRandomKey(length int) ([]byte, error) {
	key := make([]byte, length)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("failed to generate random key: %w", err)
	}
	return key, nil
}

// GenerateRandomString generates a random base64 encoded string of specified byte length
func GenerateRandomString(byteLength int) (string, error) {
	bytes, err := GenerateRandomKey(byteLength)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}
