package entra

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// RefreshToken is a refresh token together with the address it came from,
// the only one it's ever sent to. Refresh tokens may not be bound to the key
// (Entra's aren't), so whoever receives one could use it.
//
// Its fields are private to this package, and only a token endpoint's own
// answer makes one: nothing outside can read the token out, change its
// address, or pair it with another. RequestAPIToken takes no address.
type RefreshToken struct {
	token, endpoint string
}

// IsZero reports whether there's no token.
func (r RefreshToken) IsZero() bool { return r.token == "" }

// String keeps the token out of logs and error messages.
func (r RefreshToken) String() string { return "[refresh token]" }

// GoString is String, for %#v.
func (r RefreshToken) GoString() string { return r.String() }

// sealed is a RefreshToken as bytes.
type sealed struct {
	Token    string `json:"token"`
	Endpoint string `json:"endpoint"`
}

// Seal returns the token and its address as one piece, to keep in protected
// memory or hand to the agent. Wipe it after use.
func (r RefreshToken) Seal() ([]byte, error) {
	if r.token == "" || r.endpoint == "" {
		return nil, errors.New("no refresh token")
	}
	return json.Marshal(sealed{Token: r.token, Endpoint: r.endpoint})
}

// Unseal reads what Seal returned.
func Unseal(b []byte) (RefreshToken, error) {
	var s sealed
	if err := json.Unmarshal(b, &s); err != nil {
		return RefreshToken{}, errors.New("not a sealed refresh token") // err could quote it
	}
	if s.Token == "" || s.Endpoint == "" {
		return RefreshToken{}, errors.New("incomplete refresh token")
	}
	return RefreshToken{token: s.Token, endpoint: s.Endpoint}, nil
}

// CheckSecure reports an error unless the token's address is https. It
// doesn't say whose address it must be: that's for the sign-in to decide, and
// the token only goes back there, whoever the identity provider is.
func (r RefreshToken) CheckSecure() error {
	u, err := url.Parse(r.endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("refusing a refresh token from %q: it isn't an https address", r.endpoint)
	}
	return nil
}

// onlyTo is the last check before the network: it passes on requests to one
// address and refuses any other, whatever made them.
type onlyTo struct {
	endpoint string
	base     http.RoundTripper
}

func (o onlyTo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != o.endpoint {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, fmt.Errorf("refusing to send the refresh token to %s://%s: it came from %s", r.URL.Scheme, r.URL.Host, o.endpoint)
	}
	return o.base.RoundTrip(r)
}
