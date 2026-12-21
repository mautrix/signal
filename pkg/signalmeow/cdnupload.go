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
	"fmt"
	"mime/multipart"
	"net/textproto"

	"go.mau.fi/mautrix-signal/pkg/signalmeow/web"
)

type formField struct {
	name  string
	value string
}

// makeCDNPostForm builds a multipart form for an S3-style POST upload to the CDN.
// The fields are written in the given order, followed by the file itself.
func makeCDNPostForm(fields []formField, data []byte) (*web.HTTPReqOpt, error) {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	var closed bool
	// This isn't necessary in practice, just do it to avoid linter warnings
	defer func() {
		if !closed {
			_ = writer.Close()
		}
	}()
	for _, field := range fields {
		err := writer.WriteField(field.name, field.value)
		if err != nil {
			return nil, fmt.Errorf("failed to write multipart field %s: %w", field.name, err)
		}
	}
	filePart, err := writer.CreatePart(textproto.MIMEHeader{
		"Content-Type":        []string{"application/octet-stream"},
		"Content-Disposition": []string{`form-data; name="file"`},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create multipart file part: %w", err)
	}
	_, err = filePart.Write(data)
	if err != nil {
		return nil, fmt.Errorf("failed to write file data to multipart body: %w", err)
	}
	err = writer.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to close multipart writer: %w", err)
	}
	closed = true
	return &web.HTTPReqOpt{
		Body:        buf.Bytes(),
		ContentType: web.ContentType(writer.FormDataContentType()),
	}, nil
}
