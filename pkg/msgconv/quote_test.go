// mautrix-signal - A Matrix-Signal puppeting bridge.
// Copyright (C) 2025 Tulir Asokan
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

package msgconv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"maunium.net/go/mautrix/bridgev2/database"

	"go.mau.fi/mautrix-signal/pkg/signalid"
	"go.mau.fi/mautrix-signal/pkg/signalmeow/protobuf/signalpb"
)

func testAtt(contentType, fileName string) *signalpb.AttachmentPointer {
	a := &signalpb.AttachmentPointer{ContentType: proto.String(contentType)}
	if fileName != "" {
		a.FileName = proto.String(fileName)
	}
	return a
}

func TestQuoteAttachmentInfo(t *testing.T) {
	tests := []struct {
		name         string
		dm           *signalpb.DataMessage
		wantType     string
		wantFileName string
	}{
		{"image", &signalpb.DataMessage{Attachments: []*signalpb.AttachmentPointer{testAtt("image/png", "a.png")}}, "image/png", "a.png"},
		{"long text first then image", &signalpb.DataMessage{Attachments: []*signalpb.AttachmentPointer{
			testAtt(LongTextContentType, ""), testAtt("image/jpeg", "b.jpg"),
		}}, "image/jpeg", "b.jpg"},
		{"long text only", &signalpb.DataMessage{Attachments: []*signalpb.AttachmentPointer{testAtt(LongTextContentType, "")}}, "", ""},
		{"preview image only", &signalpb.DataMessage{Preview: []*signalpb.Preview{{Image: testAtt("image/webp", "")}}}, "image/webp", ""},
		{"preview without image", &signalpb.DataMessage{Preview: []*signalpb.Preview{{}}}, "", ""},
		{"none", &signalpb.DataMessage{}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct, fn := QuoteAttachmentInfo(tt.dm)
			assert.Equal(t, tt.wantType, ct)
			assert.Equal(t, tt.wantFileName, fn)
		})
	}
}

func TestSetQuoteInfo_ViewOnce(t *testing.T) {
	dm := &signalpb.DataMessage{
		IsViewOnce:  proto.Bool(true),
		Attachments: []*signalpb.AttachmentPointer{testAtt("image/png", "secret.png")},
	}
	meta := &signalid.MessageMetadata{}
	SetQuoteInfo(meta, dm)
	assert.Empty(t, meta.QuoteContentType)
	assert.Empty(t, meta.QuoteFileName)

	dm.IsViewOnce = nil
	SetQuoteInfo(meta, dm)
	assert.Equal(t, "image/png", meta.QuoteContentType)
	assert.Equal(t, "secret.png", meta.QuoteFileName)
}

func TestMakeQuote(t *testing.T) {
	aci := []byte{1, 2, 3}
	reply := func(meta *signalid.MessageMetadata) *database.Message {
		return &database.Message{Metadata: meta}
	}
	t.Run("stored content type", func(t *testing.T) {
		q := makeQuote(aci, 123, reply(&signalid.MessageMetadata{
			ContainsAttachments: true, QuoteContentType: "image/png", QuoteFileName: "a.png",
		}))
		require.Len(t, q.Attachments, 1)
		require.NotNil(t, q.Attachments[0])
		assert.Equal(t, "image/png", q.Attachments[0].GetContentType())
		assert.Equal(t, "a.png", q.Attachments[0].GetFileName())
		assert.Equal(t, uint64(123), q.GetId())
	})
	t.Run("preview image only", func(t *testing.T) {
		q := makeQuote(aci, 1, reply(&signalid.MessageMetadata{QuoteContentType: "image/webp"}))
		require.Len(t, q.Attachments, 1)
		assert.Equal(t, "image/webp", q.Attachments[0].GetContentType())
		assert.Nil(t, q.Attachments[0].FileName)
	})
	t.Run("legacy metadata", func(t *testing.T) {
		q := makeQuote(aci, 1, reply(&signalid.MessageMetadata{ContainsAttachments: true}))
		require.Len(t, q.Attachments, 1)
		require.NotNil(t, q.Attachments[0])
		assert.Equal(t, "application/octet-stream", q.Attachments[0].GetContentType())
	})
	t.Run("no attachments", func(t *testing.T) {
		q := makeQuote(aci, 1, reply(&signalid.MessageMetadata{}))
		assert.Empty(t, q.Attachments)
	})
}
