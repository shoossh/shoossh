package agent

import "errors"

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
