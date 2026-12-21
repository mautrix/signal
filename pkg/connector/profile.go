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
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/id"

	"go.mau.fi/mautrix-signal/pkg/signalid"
	"go.mau.fi/mautrix-signal/pkg/signalmeow"
)

var _ bridgev2.ProfileUpdatingNetworkAPI = (*SignalClient)(nil)

func (s *SignalClient) UpdateProfile(ctx context.Context, params *bridgev2.ProfileUpdateParams) error {
	update, err := makeProfileUpdate(ctx, params, func(ctx context.Context, uri id.ContentURIString) ([]byte, error) {
		return s.Main.Bridge.Bot.DownloadMedia(ctx, uri, nil)
	})
	if err != nil {
		return err
	}
	err = s.Client.UpdateOwnProfile(ctx, update)
	if err != nil {
		return wrapProfileUpdateError(err)
	}
	s.refreshOwnProfile(ctx)
	return nil
}

type mediaDownloader func(ctx context.Context, uri id.ContentURIString) ([]byte, error)

// makeProfileUpdate turns a Matrix profile change into a Signal one, downloading a new avatar if needed.
func makeProfileUpdate(ctx context.Context, params *bridgev2.ProfileUpdateParams, download mediaDownloader) (signalmeow.ProfileUpdate, error) {
	var update signalmeow.ProfileUpdate
	if params.Name != nil {
		// Signal splits names into given and family name, a single Matrix name is used as the given name.
		name := strings.TrimSpace(strings.ReplaceAll(*params.Name, "\x00", ""))
		if name == "" {
			return update, bridgev2.RespError(mautrix.MInvalidParam.WithMessage("Signal profile name can't be empty"))
		}
		update.Name = &name
	}
	if params.Avatar != nil {
		var avatar []byte
		if *params.Avatar != "" {
			var err error
			avatar, err = download(ctx, *params.Avatar)
			if err != nil {
				return update, fmt.Errorf("failed to download avatar: %w", err)
			} else if len(avatar) > signalmeow.MaxProfileAvatarSize {
				return update, bridgev2.RespError(mautrix.MTooLarge.WithMessage("Avatar is too large for Signal"))
			} else if !strings.HasPrefix(http.DetectContentType(avatar), "image/") {
				return update, bridgev2.RespError(mautrix.MInvalidParam.WithMessage("Avatar must be an image"))
			}
		}
		update.Avatar = &avatar
	}
	return update, nil
}

func wrapProfileUpdateError(err error) error {
	switch {
	case errors.Is(err, signalmeow.ErrProfileNameEmpty):
		return bridgev2.RespError(mautrix.MInvalidParam.WithMessage("Signal profile name can't be empty"))
	case errors.Is(err, signalmeow.ErrProfileNameTooLong):
		return bridgev2.RespError(mautrix.MInvalidParam.WithMessage("Name is too long for Signal"))
	case errors.Is(err, signalmeow.ErrProfileAvatarTooLarge):
		return bridgev2.RespError(mautrix.MTooLarge.WithMessage("Avatar is too large for Signal"))
	case errors.Is(err, signalmeow.ErrOwnProfileKeyMissing), errors.Is(err, signalmeow.ErrOwnProfileNameMissing):
		return fmt.Errorf("%w: %w", bridgev2.RespError(mautrix.MUnknown.WithMessage("Your Signal profile isn't set up yet, set a name in Signal on your phone first")), err)
	default:
		return wrapRespError(err)
	}
}

// refreshOwnProfile fetches the account's own profile again and updates its ghost and remote profile.
func (s *SignalClient) refreshOwnProfile(ctx context.Context) {
	log := zerolog.Ctx(ctx)
	ghost, err := s.Main.Bridge.GetGhostByID(ctx, signalid.MakeUserID(s.Client.Store.ACI))
	if err != nil {
		log.Err(err).Msg("Failed to get own ghost to refresh profile")
		return
	}
	info, err := s.GetUserInfoWithRefreshAfter(ctx, ghost, 0)
	if err != nil {
		log.Err(err).Msg("Failed to refresh own profile")
		return
	} else if info != nil {
		ghost.UpdateInfo(ctx, info)
	}
	s.updateRemoteProfile(ctx, true)
}
