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
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mau.fi/mautrix-signal/pkg/libsignalgo"
	"go.mau.fi/mautrix-signal/pkg/signalmeow/web"
)

func testProfileKey() libsignalgo.ProfileKey {
	var key libsignalgo.ProfileKey
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestEncryptBytesRoundTrip(t *testing.T) {
	key := testProfileKey()
	plaintext := []byte("\x89PNG\r\n\x1a\nnot really a png")
	encrypted, err := encryptBytes(key, plaintext)
	require.NoError(t, err)
	assert.Len(t, encrypted, NONCE_LENGTH+len(plaintext)+TAG_LENGTH_BYTES)
	decrypted, err := decryptBytes(key[:], encrypted)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestEncryptProfileName(t *testing.T) {
	key := testProfileKey()
	tests := []struct {
		name       string
		input      string
		wantLength int
		wantErr    error
	}{
		{"short", "Alice\x00Smith", NONCE_LENGTH + profileNameShortPaddedLength + TAG_LENGTH_BYTES, nil},
		{"exactly short padding", string(bytes.Repeat([]byte("a"), profileNameShortPaddedLength)), 81, nil},
		{"long", string(bytes.Repeat([]byte("ä"), 40)), NONCE_LENGTH + profileNameLongPaddedLength + TAG_LENGTH_BYTES, nil},
		{"empty", "", 0, ErrProfileNameEmpty},
		{"too long", string(bytes.Repeat([]byte("a"), profileNameLongPaddedLength+1)), 0, ErrProfileNameTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encrypted, err := encryptProfileName(key, tt.input)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			// The server only accepts these two sizes.
			assert.Len(t, encrypted, tt.wantLength)
			decrypted, err := decryptString(&key, encrypted)
			require.NoError(t, err)
			assert.Equal(t, tt.input, decrypted)
		})
	}
}

func testCurrentProfile(t *testing.T, key libsignalgo.ProfileKey, avatar string) *ProfileResponse {
	name, err := encryptProfileName(key, "Alice")
	require.NoError(t, err)
	about, err := encryptString(key, "Hello there", 128)
	require.NoError(t, err)
	emoji, err := encryptString(key, "👋", 32)
	require.NoError(t, err)
	return &ProfileResponse{
		Name:               name,
		About:              about,
		AboutEmoji:         emoji,
		Avatar:             avatar,
		PaymentAddress:     []byte("encrypted payment address"),
		PhoneNumberSharing: []byte("encrypted sharing flag"),
	}
}

func TestBuildProfileWriteAvatarKeepsOtherFields(t *testing.T) {
	key := testProfileKey()
	current := testCurrentProfile(t, key, "profiles/old")
	avatar := []byte("new picture")
	write, err := buildProfileWrite(current, key, "version", []byte("commitment"), ProfileUpdate{Avatar: &avatar})
	require.NoError(t, err)
	assert.Equal(t, "version", write.Version)
	assert.Equal(t, []byte("commitment"), write.Commitment)
	assert.Equal(t, current.Name, write.Name)
	assert.Equal(t, current.About, write.About)
	assert.Equal(t, current.AboutEmoji, write.AboutEmoji)
	assert.Equal(t, current.PaymentAddress, write.PaymentAddress)
	assert.Equal(t, current.PhoneNumberSharing, write.PhoneNumberSharing)
	assert.True(t, write.Avatar)
	assert.False(t, write.SameAvatar)
}

func TestBuildProfileWriteRemoveAvatar(t *testing.T) {
	key := testProfileKey()
	current := testCurrentProfile(t, key, "profiles/old")
	empty := []byte{}
	write, err := buildProfileWrite(current, key, "version", nil, ProfileUpdate{Avatar: &empty})
	require.NoError(t, err)
	assert.False(t, write.Avatar)
	assert.False(t, write.SameAvatar)
	assert.Equal(t, current.Name, write.Name)
}

func TestBuildProfileWriteNameKeepsAvatar(t *testing.T) {
	key := testProfileKey()
	for _, currentAvatar := range []string{"profiles/old", ""} {
		current := testCurrentProfile(t, key, currentAvatar)
		name := "Bob"
		write, err := buildProfileWrite(current, key, "version", nil, ProfileUpdate{Name: &name})
		require.NoError(t, err)
		assert.Equal(t, currentAvatar != "", write.Avatar)
		assert.Equal(t, currentAvatar != "", write.SameAvatar)
		assert.Equal(t, current.About, write.About)
		decrypted, err := decryptString(&key, write.Name)
		require.NoError(t, err)
		assert.Equal(t, "Bob", decrypted)
	}
}

func TestBuildProfileWriteNeedsName(t *testing.T) {
	key := testProfileKey()
	current := testCurrentProfile(t, key, "")
	current.Name = nil
	avatar := []byte("picture")
	_, err := buildProfileWrite(current, key, "version", nil, ProfileUpdate{Avatar: &avatar})
	assert.ErrorIs(t, err, ErrOwnProfileNameMissing)
	empty := ""
	_, err = buildProfileWrite(current, key, "version", nil, ProfileUpdate{Name: &empty})
	assert.ErrorIs(t, err, ErrProfileNameEmpty)
}

func TestProfileWriteJSON(t *testing.T) {
	key := testProfileKey()
	current := testCurrentProfile(t, key, "")
	current.PaymentAddress = nil
	avatar := []byte("picture")
	write, err := buildProfileWrite(current, key, "abcd", []byte{1, 2, 3}, ProfileUpdate{Avatar: &avatar})
	require.NoError(t, err)
	data, err := json.Marshal(write)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(data, &fields))
	assert.Equal(t, "abcd", fields["version"])
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), fields["commitment"])
	assert.Equal(t, base64.StdEncoding.EncodeToString(current.Name), fields["name"])
	assert.Equal(t, base64.StdEncoding.EncodeToString(current.About), fields["about"])
	assert.Equal(t, base64.StdEncoding.EncodeToString(current.AboutEmoji), fields["aboutEmoji"])
	assert.Equal(t, base64.StdEncoding.EncodeToString(current.PhoneNumberSharing), fields["phoneNumberSharing"])
	assert.Equal(t, true, fields["avatar"])
	assert.Equal(t, false, fields["sameAvatar"])
	assert.NotContains(t, fields, "paymentAddress")
	// Leaving badgeIds out keeps the account's badges as they are.
	assert.NotContains(t, fields, "badgeIds")
}

func TestProfileResponseParsesWritableFields(t *testing.T) {
	var resp ProfileResponse
	err := json.Unmarshal([]byte(`{"name":"AQID","paymentAddress":"BAU=","phoneNumberSharing":"Bg==","avatar":"profiles/x"}`), &resp)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3}, resp.Name)
	assert.Equal(t, []byte{4, 5}, resp.PaymentAddress)
	assert.Equal(t, []byte{6}, resp.PhoneNumberSharing)
	assert.Equal(t, "profiles/x", resp.Avatar)
}

func TestProfileWriteStatusError(t *testing.T) {
	assert.NoError(t, profileWriteStatusError(http.StatusOK))
	assert.NoError(t, profileWriteStatusError(http.StatusNoContent))
	assert.ErrorIs(t, profileWriteStatusError(http.StatusTooManyRequests), ErrRateLimited)
	assert.ErrorIs(t, profileWriteStatusError(http.StatusForbidden), AuthorizationFailedError)
	assert.ErrorIs(t, profileWriteStatusError(http.StatusUnauthorized), AuthorizationFailedError)
	var statusErr web.HTTPStatusError
	require.ErrorAs(t, profileWriteStatusError(http.StatusBadRequest), &statusErr)
	assert.Equal(t, http.StatusBadRequest, statusErr.StatusCode)
}

func TestProfileAvatarFormBody(t *testing.T) {
	attrs := &profileAvatarUploadAttributes{
		Key:        "profiles/abc",
		Credential: "cred",
		ACL:        "private",
		Algorithm:  "AWS4-HMAC-SHA256",
		Date:       "20261221T000000Z",
		Policy:     "policy",
		Signature:  "sig",
	}
	req, err := attrs.makeFormBody([]byte("encrypted"))
	require.NoError(t, err)
	_, params, err := mime.ParseMediaType(string(req.ContentType))
	require.NoError(t, err)
	reader := multipart.NewReader(bytes.NewReader(req.Body), params["boundary"])
	var names []string
	values := map[string]string{}
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		data, err := io.ReadAll(part)
		require.NoError(t, err)
		names = append(names, part.FormName())
		values[part.FormName()] = string(data)
	}
	assert.Equal(t, []string{
		"key", "acl", "x-amz-algorithm", "x-amz-credential", "x-amz-date", "policy", "x-amz-signature", "Content-Type", "file",
	}, names)
	assert.Equal(t, "profiles/abc", values["key"])
	assert.Equal(t, "sig", values["x-amz-signature"])
	assert.Equal(t, "encrypted", values["file"])
}
