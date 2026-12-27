package qveil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
)

const voucherVaultHeader = "QVEIL-VOUCHER-VAULT-V1:"

// SealVoucherVault encrypts a user's RFC 9474 blind vouchers client-side using a 65,536-round
// SHA3-256 KDF + AES-256-GCM so users can safely back up paid 30-day / 1-year packs to cloud
// storage or paper without ever creating an account or leaking pass material.
func SealVoucherVault(vouchers []*AccessVoucher, passphrase string) ([]byte, error) {
	if len(vouchers) == 0 {
		return nil, errors.New("cannot seal empty voucher list")
	}
	if len(passphrase) < 8 {
		return nil, errors.New("passphrase must be at least 8 characters")
	}
	plain, err := json.Marshal(vouchers)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plain)

	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	key := deriveKeystoreAEADKey(passphrase, salt)
	defer zeroBytes(key)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, []byte(voucherVaultHeader))

	out := make([]byte, 0, len(voucherVaultHeader)+16+12+len(ct))
	out = append(out, voucherVaultHeader...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenVoucherVault decrypts and authenticates a client-side sealed voucher vault backup.
func OpenVoucherVault(blob []byte, passphrase string) ([]*AccessVoucher, error) {
	if len(blob) < len(voucherVaultHeader)+16+12+16 || string(blob[:len(voucherVaultHeader)]) != voucherVaultHeader {
		return nil, errors.New("invalid Q-Veil encrypted voucher vault header")
	}
	body := blob[len(voucherVaultHeader):]
	salt := body[:16]
	nonce := body[16:28]
	ct := body[28:]

	key := deriveKeystoreAEADKey(passphrase, salt)
	defer zeroBytes(key)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(voucherVaultHeader))
	if err != nil {
		return nil, errors.New("wrong passphrase or tampered voucher vault")
	}
	defer zeroBytes(plain)

	var vouchers []*AccessVoucher
	if err := json.Unmarshal(plain, &vouchers); err != nil {
		return nil, err
	}
	return vouchers, nil
}
