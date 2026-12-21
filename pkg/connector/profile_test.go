// mautrix-signal - A Matrix-Signal puppeting bridge.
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
package connector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/mautrix-signal/pkg/signalmeow"
)

var pngHeader = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

type fakeDownloader struct {
	data  []byte
	err   error
	calls []id.ContentURIString
}

func (f *fakeDownloader) download(_ context.Context, uri id.ContentURIString) ([]byte, error) {
	f.calls = append(f.calls, uri)
	return f.data, f.err
}

func ptrTo[T any](val T) *T {
	return &val
}

func assertRespError(t *testing.T, err error, want mautrix.RespError) {
	t.Helper()
	var respErr bridgev2.RespError
	require.True(t, errors.As(err, &respErr), "expected a RespError, got %v", err)
	assert.Equal(t, want.ErrCode, respErr.ErrCode)
}

func TestMakeProfileUpdateAvatar(t *testing.T) {
	dl := &fakeDownloader{data: pngHeader}
	update, err := makeProfileUpdate(context.Background(), &bridgev2.ProfileUpdateParams{
		Avatar: ptrTo(id.ContentURIString("mxc://example.com/abc")),
	}, dl.download)
	require.NoError(t, err)
	assert.Equal(t, []id.ContentURIString{"mxc://example.com/abc"}, dl.calls)
	require.NotNil(t, update.Avatar)
	assert.Equal(t, pngHeader, *update.Avatar)
	assert.Nil(t, update.Name)
}

func TestMakeProfileUpdateRemoveAvatar(t *testing.T) {
	dl := &fakeDownloader{}
	update, err := makeProfileUpdate(context.Background(), &bridgev2.ProfileUpdateParams{
		Avatar: ptrTo(id.ContentURIString("")),
	}, dl.download)
	require.NoError(t, err)
	assert.Empty(t, dl.calls)
	require.NotNil(t, update.Avatar)
	assert.Empty(t, *update.Avatar)
}

func TestMakeProfileUpdateRejectsBadAvatars(t *testing.T) {
	ctx := context.Background()
	params := &bridgev2.ProfileUpdateParams{Avatar: ptrTo(id.ContentURIString("mxc://example.com/abc"))}

	_, err := makeProfileUpdate(ctx, params, (&fakeDownloader{data: []byte("just some text")}).download)
	assertRespError(t, err, mautrix.MInvalidParam)

	tooLarge := append(bytes.Clone(pngHeader), make([]byte, signalmeow.MaxProfileAvatarSize)...)
	_, err = makeProfileUpdate(ctx, params, (&fakeDownloader{data: tooLarge}).download)
	assertRespError(t, err, mautrix.MTooLarge)

	downloadErr := errors.New("media repo down")
	_, err = makeProfileUpdate(ctx, params, (&fakeDownloader{err: downloadErr}).download)
	assert.ErrorIs(t, err, downloadErr)
}

func TestMakeProfileUpdateName(t *testing.T) {
	dl := &fakeDownloader{}
	update, err := makeProfileUpdate(context.Background(), &bridgev2.ProfileUpdateParams{
		Name: ptrTo("  Alice Smith \x00 "),
	}, dl.download)
	require.NoError(t, err)
	require.NotNil(t, update.Name)
	assert.Equal(t, "Alice Smith", *update.Name)
	assert.Nil(t, update.Avatar)
	assert.Empty(t, dl.calls)

	_, err = makeProfileUpdate(context.Background(), &bridgev2.ProfileUpdateParams{Name: ptrTo("   ")}, dl.download)
	assertRespError(t, err, mautrix.MInvalidParam)
}

func TestWrapProfileUpdateError(t *testing.T) {
	assertRespError(t, wrapProfileUpdateError(signalmeow.ErrProfileNameTooLong), mautrix.MInvalidParam)
	assertRespError(t, wrapProfileUpdateError(signalmeow.ErrProfileAvatarTooLarge), mautrix.MTooLarge)
	assertRespError(t, wrapProfileUpdateError(fmt.Errorf("wrapped: %w", signalmeow.ErrRateLimited)), mautrix.MLimitExceeded)
	assertRespError(t, wrapProfileUpdateError(signalmeow.AuthorizationFailedError), mautrix.MForbidden)
	err := wrapProfileUpdateError(signalmeow.ErrOwnProfileKeyMissing)
	assertRespError(t, err, mautrix.MUnknown)
	assert.ErrorIs(t, err, signalmeow.ErrOwnProfileKeyMissing)
}

func TestCapabilitiesAdvertiseProfileUpdate(t *testing.T) {
	assert.True(t, (&SignalConnector{}).GetCapabilities().Provisioning.ProfileUpdate)
}
