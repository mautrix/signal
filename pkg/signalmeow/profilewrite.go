// mautrix-signal - A Matrix-signal puppeting bridge.
// Copyright (C) 2026 Tulir Asokan
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package signalmeow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"go.mau.fi/util/random"

	"go.mau.fi/mautrix-signal/pkg/libsignalgo"
	"go.mau.fi/mautrix-signal/pkg/signalmeow/web"
)

// Padded plaintext lengths of profile names, see Signal's ProfileCipher.
const (
	profileNameShortPaddedLength = 53
	profileNameLongPaddedLength  = 257
)

// MaxProfileAvatarSize is the largest profile picture that will be uploaded.
const MaxProfileAvatarSize = 10 * 1024 * 1024

var (
	ErrOwnProfileKeyMissing  = errors.New("own profile key not found")
	ErrOwnProfileNameMissing = errors.New("own profile has no name")
	ErrProfileNameEmpty      = errors.New("profile name can't be empty")
	ErrProfileNameTooLong    = errors.New("profile name is too long")
	ErrProfileAvatarTooLarge = errors.New("profile avatar is too large")
)

// ProfileUpdate describes a change to the logged-in account's own profile.
// Fields left nil stay as they are.
type ProfileUpdate struct {
	// Name replaces the profile name. A NUL byte separates the given name from the family name.
	Name *string
	// Avatar replaces the profile picture with the given unencrypted image.
	// An empty slice removes the picture.
	Avatar *[]byte
}

// profileWrite is the body of PUT /v1/profile.
//
// The server replaces the whole profile with it, so every encrypted field that
// isn't being changed must be sent again as it was. Badges are omitted, which
// leaves them as they are.
type profileWrite struct {
	Version            string `json:"version"`
	Commitment         []byte `json:"commitment"`
	Name               []byte `json:"name"`
	About              []byte `json:"about,omitempty"`
	AboutEmoji         []byte `json:"aboutEmoji,omitempty"`
	PaymentAddress     []byte `json:"paymentAddress,omitempty"`
	PhoneNumberSharing []byte `json:"phoneNumberSharing,omitempty"`
	Avatar             bool   `json:"avatar"`
	SameAvatar         bool   `json:"sameAvatar"`
}

// profileAvatarUploadAttributes is returned by PUT /v1/profile when a new avatar is to be uploaded.
type profileAvatarUploadAttributes struct {
	Key        string `json:"key"`
	Credential string `json:"credential"`
	ACL        string `json:"acl"`
	Algorithm  string `json:"algorithm"`
	Date       string `json:"date"`
	Policy     string `json:"policy"`
	Signature  string `json:"signature"`
}

func (attrs *profileAvatarUploadAttributes) makeFormBody(encryptedAvatar []byte) (*web.HTTPReqOpt, error) {
	return makeCDNPostForm([]formField{
		{"key", attrs.Key},
		{"acl", attrs.ACL},
		{"x-amz-algorithm", attrs.Algorithm},
		{"x-amz-credential", attrs.Credential},
		{"x-amz-date", attrs.Date},
		{"policy", attrs.Policy},
		{"x-amz-signature", attrs.Signature},
		{"Content-Type", "application/octet-stream"},
	}, encryptedAvatar)
}

func encryptProfileName(key libsignalgo.ProfileKey, name string) ([]byte, error) {
	if name == "" {
		return nil, ErrProfileNameEmpty
	} else if len(name) > profileNameLongPaddedLength {
		return nil, ErrProfileNameTooLong
	}
	paddedLength := profileNameShortPaddedLength
	if len(name) > profileNameShortPaddedLength {
		paddedLength = profileNameLongPaddedLength
	}
	return encryptString(key, name, paddedLength)
}

func encryptBytes(key libsignalgo.ProfileKey, plaintext []byte) ([]byte, error) {
	nonce := random.Bytes(NONCE_LENGTH)
	ciphertext, err := AesgcmEncrypt(key[:], nonce, plaintext)
	if err != nil {
		return nil, err
	}
	return append(nonce, ciphertext...), nil
}

// buildProfileWrite makes the request body for changing the current profile as described by update.
func buildProfileWrite(
	current *ProfileResponse,
	key libsignalgo.ProfileKey,
	version string,
	commitment []byte,
	update ProfileUpdate,
) (*profileWrite, error) {
	write := &profileWrite{
		Version:            version,
		Commitment:         commitment,
		Name:               current.Name,
		About:              current.About,
		AboutEmoji:         current.AboutEmoji,
		PaymentAddress:     current.PaymentAddress,
		PhoneNumberSharing: current.PhoneNumberSharing,
		Avatar:             current.Avatar != "",
		SameAvatar:         current.Avatar != "",
	}
	if update.Name != nil {
		var err error
		write.Name, err = encryptProfileName(key, *update.Name)
		if err != nil {
			return nil, err
		}
	} else if len(write.Name) == 0 {
		return nil, ErrOwnProfileNameMissing
	}
	if update.Avatar != nil {
		write.Avatar = len(*update.Avatar) > 0
		write.SameAvatar = false
	}
	return write, nil
}

// UpdateOwnProfile changes the name and/or picture of the logged-in account's profile.
// Other devices are told to fetch the new profile afterwards.
func (cli *Client) UpdateOwnProfile(ctx context.Context, update ProfileUpdate) error {
	log := zerolog.Ctx(ctx).With().Str("action", "update own profile").Logger()
	ctx = log.WithContext(ctx)
	if update.Avatar != nil && len(*update.Avatar) > MaxProfileAvatarSize {
		return ErrProfileAvatarTooLarge
	}
	aci := cli.Store.ACI
	profileKey, err := cli.Store.RecipientStore.MyProfileKey(ctx)
	if err != nil {
		return fmt.Errorf("failed to get own profile key: %w", err)
	} else if profileKey.IsEmpty() {
		return ErrOwnProfileKeyMissing
	}
	version, err := profileKey.GetProfileKeyVersion(aci)
	if err != nil {
		return fmt.Errorf("failed to get profile key version: %w", err)
	}
	commitment, err := profileKey.GetCommitment(aci)
	if err != nil {
		return fmt.Errorf("failed to get profile key commitment: %w", err)
	}
	current, err := cli.fetchProfileResponse(ctx, aci, nil, profileKey)
	if err != nil {
		return fmt.Errorf("failed to fetch current profile: %w", err)
	}
	write, err := buildProfileWrite(current, *profileKey, version.String(), commitment[:], update)
	if err != nil {
		return err
	}
	var encryptedAvatar []byte
	if write.Avatar && !write.SameAvatar {
		encryptedAvatar, err = encryptBytes(*profileKey, *update.Avatar)
		if err != nil {
			return fmt.Errorf("failed to encrypt avatar: %w", err)
		}
	}
	reqData, err := json.Marshal(write)
	if err != nil {
		return fmt.Errorf("failed to marshal profile update: %w", err)
	}
	resp, err := cli.AuthedWS.SendRequest(ctx, http.MethodPut, "/v1/profile", reqData, nil)
	if err != nil {
		return fmt.Errorf("failed to send profile update: %w", err)
	}
	if err = profileWriteStatusError(int(resp.GetStatus())); err != nil {
		return err
	}
	if encryptedAvatar != nil {
		var attrs profileAvatarUploadAttributes
		if err = json.Unmarshal(resp.Body, &attrs); err != nil {
			return fmt.Errorf("failed to parse avatar upload attributes: %w", err)
		} else if attrs.Key == "" {
			return errors.New("server didn't return avatar upload attributes")
		}
		if err = cli.uploadProfileAvatar(ctx, &attrs, encryptedAvatar); err != nil {
			return err
		}
	}
	cli.dropCachedProfile(aci)
	log.Info().
		Bool("name_changed", update.Name != nil).
		Bool("avatar_changed", update.Avatar != nil).
		Msg("Updated own profile")
	if err = cli.SendFetchLatestLocalProfile(ctx); err != nil {
		log.Warn().Err(err).Msg("Failed to tell other devices about profile change")
	}
	return nil
}

func profileWriteStatusError(status int) error {
	switch {
	case status >= 200 && status < 300:
		return nil
	case status == http.StatusTooManyRequests:
		return ErrRateLimited
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%w: profile update returned status %d", AuthorizationFailedError, status)
	default:
		return fmt.Errorf("profile update failed: %w", web.HTTPStatusError{StatusCode: status, Status: http.StatusText(status)})
	}
}

func (cli *Client) uploadProfileAvatar(ctx context.Context, attrs *profileAvatarUploadAttributes, encryptedAvatar []byte) error {
	req, err := attrs.makeFormBody(encryptedAvatar)
	if err != nil {
		return fmt.Errorf("failed to prepare avatar upload: %w", err)
	}
	resp, err := web.SendHTTPRequest(ctx, web.CDN1Hostname, http.MethodPost, "/", req)
	if err != nil {
		return fmt.Errorf("failed to upload avatar: %w", err)
	}
	defer web.CloseBody(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("failed to upload avatar: %w", web.HTTPStatusError{StatusCode: resp.StatusCode, Status: resp.Status})
	}
	return nil
}

// dropCachedProfile forgets the cached profile of signalID so the next fetch gets a fresh one.
func (cli *Client) dropCachedProfile(signalID uuid.UUID) {
	cacheKey := signalID.String()
	cli.ProfileCache.lock.Lock()
	defer cli.ProfileCache.lock.Unlock()
	delete(cli.ProfileCache.profiles, cacheKey)
	delete(cli.ProfileCache.errors, cacheKey)
	delete(cli.ProfileCache.errorKeys, cacheKey)
	delete(cli.ProfileCache.lastFetched, cacheKey)
	cli.ProfileCache.generation[cacheKey]++
}
