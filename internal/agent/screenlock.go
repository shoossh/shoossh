package agent

import (
	"errors"
	"fmt"
	"strings"
)

// ErrScreenLocked is returned for requests refused because the computer's
// screen is locked.
var ErrScreenLocked = errors.New("agent: this computer is locked")

// SetScreenLock sets a function that reports whether the computer's screen
// is locked. While it is, the agent offers and signs with no key, as if
// locked with ssh-add -x; the controls on the control socket, such as
// signing out, still work, and the certificate is still renewed. nil, the
// default, ignores the screen. locked is called for every request.
func (a *Agent) SetScreenLock(locked func() bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.screenLocked = locked
}

// behindScreenLock asks SetScreenLock's function. Call it without a.mu
// held: it may take a moment.
func (a *Agent) behindScreenLock() bool {
	a.mu.RLock()
	locked := a.screenLocked
	a.mu.RUnlock()
	return locked != nil && locked()
}

// ErrHeld is returned for requests refused because of SetHold.
var ErrHeld = errors.New("agent: not answering")

// SetHold makes the agent offer and sign with no key, as while the screen is
// locked, and say why; "" ends it.
func (a *Agent) SetHold(why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hold = why
}

// heldBack returns why the agent isn't answering requests for keys: an
// ErrHeld or ErrScreenLocked, or nil. Call it without a.mu held.
func (a *Agent) heldBack() error {
	a.mu.RLock()
	why := a.hold
	a.mu.RUnlock()
	if why != "" {
		return fmt.Errorf("%w: %s", ErrHeld, why)
	}
	if a.behindScreenLock() {
		return ErrScreenLocked
	}
	return nil
}

// whyHeld is heldBack's error for the log.
func whyHeld(err error) string {
	if errors.Is(err, ErrScreenLocked) {
		return "this computer is locked"
	}
	return strings.TrimPrefix(err.Error(), ErrHeld.Error()+": ")
}
