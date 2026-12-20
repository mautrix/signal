// mautrix-signal - A Matrix-Signal puppeting bridge.
// Copyright (C) 2024 Tulir Asokan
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

package signalid

import (
	"go.mau.fi/util/jsontime"
)

type PortalMetadata struct {
	Revision               uint32 `json:"revision,omitzero"`
	ExpirationTimerVersion uint32 `json:"expiration_timer_version,omitzero"`
	// Lazy resync tracking
	LastSync    jsontime.Unix `json:"last_sync,omitzero"`
	InfoVersion uint32        `json:"info_version,omitzero"`
}

type MessageMetadata struct {
	ServerGUID          string            `json:"server_guid,omitempty"`
	ReportingToken      []byte            `json:"reporting_token,omitempty"`
	ViewOnce            bool              `json:"view_once,omitzero"`
	AttachmentType      string            `json:"attachment_type,omitempty"`
	MatrixPollOptionIDs []string          `json:"matrix_poll_option_ids,omitempty"`
	VoteCount           map[string]uint32 `json:"vote_count,omitempty"`

	LegacyContainsAttachments bool `json:"contains_attachments,omitzero"`
}

func (mm *MessageMetadata) ContainsAttachments() bool {
	return mm.LegacyContainsAttachments || mm.AttachmentType != ""
}

type UserLoginMetadata struct {
	ChatsSynced     bool               `json:"chats_synced,omitzero"`
	LastContactSync jsontime.UnixMilli `json:"last_contact_sync,omitzero"`
}

type GhostMetadata struct {
	ProfileFetchedAt jsontime.UnixMilli `json:"profile_fetched_at"`
	Username         string             `json:"username"`
}
