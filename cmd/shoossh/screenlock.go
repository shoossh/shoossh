package main

import (
	"log"
	"sync"
)

// screenLock wraps query, which reports whether the screen is locked, for
// agent.SetScreenLock. It logs changes, as seen when a request comes in.
// If query fails the screen counts as unlocked, so a computer without a
// screen lock to ask about, such as a server, still works; the log says
// so, once per problem.
func screenLock(query func() (bool, error), logger *log.Logger) func() bool {
	var mu sync.Mutex
	var was bool
	var lastErr string
	return func() bool {
		locked, err := query()
		msg := ""
		if err != nil {
			locked, msg = false, err.Error()
		}
		mu.Lock()
		defer mu.Unlock()
		if msg != "" && msg != lastErr {
			logger.Printf("can't tell whether this computer is locked, so assuming it isn't: %s", msg)
		}
		lastErr = msg
		if locked != was {
			if locked {
				logger.Printf("this computer is locked: rejecting requests for keys until it's unlocked")
			} else {
				logger.Printf("this computer is no longer locked: answering requests for keys")
			}
			was = locked
		}
		return locked
	}
}
