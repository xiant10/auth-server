package partners

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

// seal encrypts a secret setting with AES-GCM, the partner and setting as
// associated data, so a sealed value can't be moved to another partner.
func seal(key []byte, partnerID, name, plain string) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce) // Never fails; see crypto/rand.
	return gcm.Seal(nonce, nonce, []byte(plain), []byte(partnerID+"\x00"+name)), nil
}

func open(key []byte, partnerID, name string, sealed []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	if len(sealed) < gcm.NonceSize() {
		return "", errors.New("sealed secret too short")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(partnerID+"\x00"+name))
	if err != nil {
		return "", errors.New("open sealed secret")
	}
	return string(plain), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
