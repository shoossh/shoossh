package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// SetupMax is the largest setup file read: a real one is a few hundred bytes.
const SetupMax = 64 << 10

// ParseSetup reads a setup file an administrator hands out, to fill in
// Settings: JSON with tenant_id, client_id and api_scope, and optionally
// confirm_logins, privileged_requests, locked_requests and silent_sign_in. That's the format of the
// settings file and of /etc/shoossh/client.json. Each value is checked;
// any mistake fails the whole file, and so does a name it doesn't know, so
// a misspelt one isn't silently dropped. Text saved as UTF-16 (Notepad's
// "Unicode") or with a byte-order mark is accepted.
func ParseSetup(data []byte) (Settings, error) {
	if len(data) > SetupMax {
		return Settings{}, fmt.Errorf("it's %d KB; a setup file is a few lines", len(data)>>10)
	}
	data, err := setupText(data)
	if err != nil {
		return Settings{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Settings
	if err := dec.Decode(&s); err != nil {
		var typeErr *json.UnmarshalTypeError
		switch {
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return Settings{}, fmt.Errorf("it has %s, which shoossh doesn't know; the names are tenant_id, client_id, api_scope, confirm_logins, privileged_requests, locked_requests and silent_sign_in",
				strings.TrimPrefix(err.Error(), "json: unknown field "))
		case errors.As(err, &typeErr):
			return Settings{}, fmt.Errorf("%s should be text in quotes", typeErr.Field)
		default:
			return Settings{}, errors.New("it isn't a shoossh setup file (JSON with tenant_id, client_id and api_scope)")
		}
	}
	if dec.More() {
		return Settings{}, errors.New("it has more after the settings; a setup file is one {...}")
	}
	if s == (Settings{}) {
		return Settings{}, errors.New("it sets none of tenant_id, client_id and api_scope")
	}
	clean, errs := s.Clean()
	if len(errs) > 0 {
		return Settings{}, errors.Join(errs...)
	}
	return clean, nil
}

// LooksLikeSetup says whether text pasted into a field is a setup file
// rather than a value: it starts with {.
func LooksLikeSetup(v string) bool {
	return strings.HasPrefix(strings.TrimLeft(v, " \t\r\n\ufeff"), "{")
}

// setupText makes the file UTF-8 without a byte-order mark.
func setupText(data []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		data = data[3:]
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}), bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		big := data[0] == 0xFE
		data = data[2:]
		if len(data)%2 != 0 {
			return nil, errors.New("it isn't text")
		}
		u := make([]uint16, len(data)/2)
		for i := range u {
			if big {
				u[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
			} else {
				u[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
			}
		}
		data = []byte(string(utf16.Decode(u)))
	}
	if !utf8.Valid(data) {
		return nil, errors.New("it isn't text")
	}
	return data, nil
}
