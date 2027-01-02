//go:build windows || linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/keystore"
	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
	"github.com/shoossh/shoossh/internal/tray"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

const (
	trayRefresh      = 5 * time.Second
	trayRestartAfter = 30 * time.Second // between attempts to start the agent
	traySignInLimit  = 5 * time.Minute
	trayLogMax       = 1 << 20
)

func newTrayCmd(g *globalFlags) *cli.Command {
	var opts agentOptions
	var quiet bool
	cmd := &cli.Command{
		Use:   "tray",
		Short: "Show shoossh in the notification area, running the agent",
		Long: `Show an icon in the notification area (system tray) with the agent's state,
and a menu to sign in again or renew now.

The tray runs the shoossh agent itself, so it's the only thing to start at
logon. If an agent is already running, the tray shows its state instead, and
starts its own if that one stops.

Only one tray runs at a time: starting it again says so and stops.

If the tray stops unexpectedly it's started again after 5 seconds, up to 5
times in 10 minutes; why it stopped is at the end of tray.log.

Logs go to tray.log in the shoossh directory. On Windows, build it without a
console window:
  go build -ldflags -H=windowsgui -o shoossh-tray.exe ./cmd/shoossh
A binary called shoossh-tray runs the tray when started without a command.

With --quiet-until-set-up, as the Linux package's autostart entry uses, a tray
with nothing set up doesn't open Settings by itself: it waits for someone to
choose Settings… or Sign in…. That suits computers where not everyone uses
shoossh.`,
		RunE: func(cmd *cli.Command, _ []string) error {
			child := isTrayChild()
			logger, closeLog, err := openTrayLog(g, trayLogEcho(child, cmd.ErrOrStderr()))
			if err != nil {
				return err
			}
			defer closeLog()
			if !child {
				// This is the watchdog: one per session, running the tray.
				release, first := singleInstance(g.dir)
				if !first {
					logger.Printf("the tray is already running; not starting another")
					if !quiet {
						tellAlreadyRunning()
					}
					return nil
				}
				defer release()
				logger.Printf("watchdog starting: shoossh %s", currentBuild())
				errOut := trayChildErrors(logger)
				return watchTray(logger, func() (int, error) { return runTrayChild(errOut) }, time.Sleep, time.Now)
			}
			recordCrashes(g, logger)
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			t := &trayApp{g: g, opts: opts, quiet: quiet, logger: logger, ctx: ctx, cancel: cancel,
				changed: make(chan struct{}, 1)}
			t.settings = newSettingsUI(t)
			logger.Printf("tray starting: shoossh %s", currentBuild())
			pointSSHAtAgent(logger, t.agentAddress())
			go checkTrayShown(ctx, logger, quiet)
			systray.Run(t.onReady, t.onExit)
			t.wg.Wait()
			logger.Printf("tray stopped")
			return nil
		},
	}
	addAgentFlags(cmd, &opts)
	cmd.Flags().BoolVar(&quiet, "quiet-until-set-up", false, "don't open Settings by itself while nothing is set up; wait to be asked")
	return cmd
}

// settingsUI is the tray's Settings form: a native dialog on Windows, and
// a page in the browser on Linux, which has no GUI toolkit shoossh could
// use without a large dependency.
type settingsUI interface {
	open()  // show it, or bring it to the front
	close() // close it, if it's open
}

// trayApp is the running tray. Menu clicks and status changes arrive on
// other goroutines; mu guards the fields they share.
type trayApp struct {
	g      *globalFlags
	opts   agentOptions
	quiet  bool // --quiet-until-set-up
	logger *log.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	headline, detail, note *systray.MenuItem
	// privLine is the status line shown while privileged access is on.
	privLine              *systray.MenuItem
	privDotSet            bool
	signOut, settingsItem *systray.MenuItem
	settings              settingsUI
	// headlineDot and detailDot are the dots shown, set only on a change:
	// on Windows each SetIcon writes a file and rebuilds the item.
	headlineDot, detailDot tray.Dot
	dotsSet                bool
	signIn, renew          *systray.MenuItem
	// signInOther signs in with the account chooser, whatever account the
	// browser's Microsoft session holds.
	signInOther *systray.MenuItem
	// lock locks the agent, or unlocks it while isLocked.
	lock     *systray.MenuItem
	isLocked bool
	// cancelSignIn stops the sign-in under way, if any.
	cancelSignIn context.CancelFunc
	changed      chan struct{}
	// priv is the Privileged access submenu, shown only to tokens with the
	// privileged role: privFor switches it on for privDurations[i].
	priv, privOff *systray.MenuItem
	privFor       []*systray.MenuItem
	// keysMenu lists keys added with ssh-add, each a slot that removes it.
	// Menu items can't be deleted, only hidden, so there's a fixed number;
	// shownKeys are the keys the visible slots stand for.
	keysMenu, keysMore, removeAll *systray.MenuItem
	keySlots                      []*systray.MenuItem
	shownKeys                     []ssh.PublicKey
	// hostsMenu lists the hosts allowed for a while, in slots as keysMenu;
	// shownGrants are the grant IDs the visible slots stand for.
	hostsMenu, hostsMore, forgetAll *systray.MenuItem
	hostSlots                       []*systray.MenuItem
	shownGrants                     []string

	mu        sync.Mutex
	renewer   *agent.Renewer // set while this process runs the agent
	agentErr  error          // why this process's agent stopped or didn't start
	lastStart time.Time
	signingIn bool
	// signInUntil is when the sign-in under way times out (traySignInLimit).
	signInUntil time.Time
	// inBrowser: that sign-in has gone to the browser, rather than still
	// trying silently.
	inBrowser   bool
	signInError string
	// signInFailed: the last sign-in failed, so the next asks which account.
	signInFailed bool
	// autoSignInDone: the tray has already signed in once by itself. With
	// silent sign-in, once since it last had a certificate.
	autoSignInDone bool
}

func (t *trayApp) onReady() {
	systray.SetTitle("shoossh")
	// The two status lines stay enabled although they do nothing:
	// Windows draws a disabled item's text grey and greys its picture, so
	// the coloured dots would lose their colour. A click on one just
	// closes the menu (nothing reads their ClickedCh, and the library
	// drops a click no one is waiting for).
	t.headline = systray.AddMenuItem("shoossh", "")
	t.detail = systray.AddMenuItem("", "")
	t.privLine = systray.AddMenuItem("", "")
	t.privLine.Hide()
	t.note = systray.AddMenuItem("", "")
	t.note.Disable()
	t.note.Hide()
	systray.AddSeparator()
	t.signIn = systray.AddMenuItem("Sign in…", "Sign in to Entra again in your browser")
	t.signInOther = systray.AddMenuItem("Sign in with another account…", "Choose which Microsoft account to sign in with")
	t.signOut = systray.AddMenuItem("Sign out", "Forget the sign-in: SSH logins need a new sign-in")
	t.lock = systray.AddMenuItem(lockTitle, lockHint)
	t.renew = systray.AddMenuItem("Renew now", "Get a new certificate now")
	t.priv = systray.AddMenuItem("Privileged access", "Allow privileged requests, such as root logins and sudo, without a pop-up, for a while. Requests from servers still ask")
	for _, d := range privDurations {
		t.privFor = append(t.privFor, t.priv.AddSubMenuItem("For "+d.label, "Switch privileged access on for "+d.label))
	}
	t.privOff = t.priv.AddSubMenuItem("Switch off", "Switch privileged access off now")
	t.priv.Hide()
	t.privOff.Hide()
	privClicked := make(chan time.Duration, 1)
	for i, item := range t.privFor {
		go forwardClicks(t.ctx, item.ClickedCh, privClicked, privDurations[i].d)
	}
	go forwardClicks(t.ctx, t.privOff.ClickedCh, privClicked, 0)
	t.keysMenu = systray.AddMenuItem("Added keys", "Keys added to the agent with ssh-add or Pageant")
	keyClicked := make(chan int, 1)
	for i := range maxKeySlots {
		item := t.keysMenu.AddSubMenuItem("", "")
		item.Hide()
		t.keySlots = append(t.keySlots, item)
		go forwardClicks(t.ctx, item.ClickedCh, keyClicked, i)
	}
	t.keysMore = t.keysMenu.AddSubMenuItem("", "")
	t.keysMore.Disable()
	t.keysMore.Hide()
	t.removeAll = t.keysMenu.AddSubMenuItem("Remove all", "Remove every added key; the shoossh certificate stays")
	go forwardClicks(t.ctx, t.removeAll.ClickedCh, keyClicked, -1)
	t.keysMenu.Hide()
	t.hostsMenu = systray.AddMenuItem("Allowed hosts", "Hosts allowed for a while in the pop-up: click one to ask again")
	hostClicked := make(chan int, 1)
	for i := range maxHostSlots {
		item := t.hostsMenu.AddSubMenuItem("", "")
		item.Hide()
		t.hostSlots = append(t.hostSlots, item)
		go forwardClicks(t.ctx, item.ClickedCh, hostClicked, i)
	}
	t.hostsMore = t.hostsMenu.AddSubMenuItem("", "")
	t.hostsMore.Disable()
	t.hostsMore.Hide()
	t.forgetAll = t.hostsMenu.AddSubMenuItem("Forget all", "Ask again for every host")
	go forwardClicks(t.ctx, t.forgetAll.ClickedCh, hostClicked, -1)
	t.hostsMenu.Hide()
	systray.AddSeparator()
	about := systray.AddMenuItem("About", "The shoossh version, and where its files are")
	for _, line := range t.aboutLines() {
		about.AddSubMenuItem(line, "") // enabled, as grey text is hard to read; a click only closes the menu
	}
	t.settingsItem = systray.AddMenuItem("Settings…", "Tenant, app and API scope")
	openLog := systray.AddMenuItem("Open log", "Open tray.log")
	quit := systray.AddMenuItem("Quit", "Stop the tray and its agent")

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(trayRefresh)
		defer tick.Stop()
		for {
			t.superviseAgent()
			t.refresh()
			select {
			case <-t.ctx.Done():
				systray.Quit()
				return
			case <-tick.C:
			case <-t.changed:
			case <-t.signIn.ClickedCh:
				// While signing in, the item cancels the sign-in.
				if !t.stopSignIn() {
					t.startSignIn()
				}
			case <-t.signInOther.ClickedCh:
				t.beginSignIn(true, false)
			case <-t.lock.ClickedCh:
				lock := !t.isLocked
				if _, err := askLock(t.g, &lock); err != nil {
					t.logger.Printf("lock: %v", err)
				}
			case <-t.settingsItem.ClickedCh:
				t.settings.open()
			case <-t.signOut.ClickedCh:
				t.mu.Lock()
				t.autoSignInDone = true // stay signed out until asked
				t.mu.Unlock()
				if err := signOutOfAgent(t.g); err != nil {
					t.logger.Printf("sign out: %v", err)
				} else {
					t.logger.Printf("signed out")
				}
			case d := <-privClicked:
				if until, err := askPrivileged(t.g, d); err != nil {
					t.logger.Printf("privileged access: %v", err)
				} else if d == 0 {
					t.logger.Printf("privileged access switched off")
				} else {
					t.logger.Printf("privileged access asked for until %s", tray.Clock(until))
				}
			case i := <-keyClicked:
				t.removeKey(i)
			case i := <-hostClicked:
				t.forgetHost(i)
			case <-t.renew.ClickedCh:
				t.mu.Lock()
				if t.renewer != nil {
					t.renewer.Kick()
				}
				t.mu.Unlock()
			case <-openLog.ClickedCh:
				if err := openFile(t.g.trayLogPath()); err != nil {
					t.logger.Printf("open log: %v", err)
				}
			case <-quit.ClickedCh:
				t.logger.Printf("quit chosen")
				t.cancel()
			}
		}
	}()
}

func (t *trayApp) onExit() {
	t.settings.close()
	t.cancel()
}

// settingsChanged applies saved settings: a renewal now, and a redrawn
// menu.
func (t *trayApp) settingsChanged() {
	t.mu.Lock()
	if t.renewer != nil {
		t.renewer.Kick()
	}
	t.mu.Unlock()
	t.poke()
}

func (t *trayApp) poke() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// superviseAgent starts the agent in this process when no agent is
// answering, at most every trayRestartAfter.
func (t *trayApp) superviseAgent() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.renewer != nil || time.Since(t.lastStart) < trayRestartAfter || t.ctx.Err() != nil {
		return
	}
	if agent.Ping(t.agentAddress()) == nil {
		return // another agent is serving; show its state
	}
	t.lastStart = time.Now()
	started := make(chan struct{})
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		err := runAgent(t.ctx, t.g, t.opts, t.logger, func(_ string, r *agent.Renewer) {
			t.mu.Lock()
			t.renewer, t.agentErr = r, nil
			t.mu.Unlock()
			close(started)
		}, func(agent.Status) { t.poke() })
		t.mu.Lock()
		t.renewer = nil
		if err != nil && t.ctx.Err() == nil {
			t.agentErr = err
			t.logger.Printf("agent: %v", err)
		}
		t.mu.Unlock()
		t.poke()
	}()
	// Wait briefly so the first refresh sees the agent, without holding up
	// the menu if it fails slowly.
	t.mu.Unlock()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
	}
	t.mu.Lock()
}

func (t *trayApp) agentAddress() string {
	if t.opts.address != "" {
		return t.opts.address
	}
	return agent.DefaultAddress(t.g.dir)
}

// refresh redraws the icon and menu from the agent's status file.
func (t *trayApp) refresh() {
	running := agent.Ping(t.agentAddress()) == nil
	st, err := agent.ReadStatus(t.g.agentStatusPath())
	if err != nil {
		st = nil
	}
	v := tray.Describe(st, running, time.Now())
	t.isLocked = false
	if running {
		t.isLocked, _ = askLock(t.g, nil)
	}
	if t.isLocked {
		v = v.Locked()
	}

	t.mu.Lock()
	inProcess, agentErr := t.renewer != nil, t.agentErr
	signingIn, signInErr, signInUntil := t.signingIn, t.signInError, t.signInUntil
	inBrowser := t.inBrowser
	if running && st != nil && st.Silent && st.State == agent.StateOK {
		// If renewing it ever needs the user, open the browser again.
		t.autoSignInDone = false
	}
	t.mu.Unlock()
	if signingIn && !inBrowser {
		v = v.SigningInSilently()
	} else if signingIn {
		// The icon, tooltip and headline say the browser is waiting.
		v = v.SigningIn(signInUntil)
	}

	note := ""
	switch {
	case signingIn:
	case signInErr != "":
		note = "Sign-in failed: " + signInErr
	case !running && agentErr != nil:
		note = shorten(agentErr.Error())
		if errors.Is(agentErr, fs.ErrNotExist) {
			v.SignInNeeded = true
		}
	}

	// The refresh token is only ever in memory, so a newly started agent
	// needs a sign-in: start one by itself, once, instead of waiting for a
	// click.
	// Without running: on a fresh install there's no key yet, so no agent;
	// the first sign-in creates the key and starts it.
	// Where Windows signs the user in, this is for when it can't; wait then
	// for the screen to be unlocked, for the browser to be seen.
	if v.SignInNeeded && !v.SignedOut && !signingIn && !t.autoSignInDone && !t.awayFromScreen() {
		_, err := t.signInOptions()
		switch autoStart(err, t.quiet) {
		case autoOpenSettings:
			// First run: nothing set up yet, so open Settings, once.
			t.autoSignInDone = true
			t.settings.open()
		case autoWait:
			t.autoSignInDone = true
			t.logger.Printf("nothing set up yet; waiting for Settings… or Sign in…")
		case autoSignIn:
			t.autoSignInDone = true
			t.logger.Printf("signing in automatically, as the agent has no sign-in")
			t.beginSignIn(false, true)
		}
	}

	systray.SetIcon(trayIcon(v.Kind))
	systray.SetTooltip(v.Tooltip)
	t.headline.SetTitle(v.Headline)
	t.detail.SetTitle(v.Detail)
	setMenuBold(t.headline, v.HeadlineBold)
	t.setDot(t.headline, &t.headlineDot, v.HeadlineDot)
	t.setDot(t.detail, &t.detailDot, v.DetailDot)
	if v.Privileged != "" {
		t.privLine.SetTitle(v.Privileged)
		if !t.privDotSet {
			t.privLine.SetIcon(dotIcon(tray.DotBad))
			t.privDotSet = true
		}
		t.privLine.Show()
	} else {
		t.privLine.Hide()
	}
	if note == "" && inProcess && t.locked() {
		note = "Agent locked: ssh-add -X unlocks it"
	}
	if note == "" && running && st != nil && st.State == agent.StateOK && !st.PAM && st.PAMError != "" {
		// SSH works; say why sudo and the like through shoossh don't.
		note = "PAM unavailable: " + shorten(st.PAMError)
	}
	if note != "" {
		t.note.SetTitle(note)
		t.note.Show()
	} else {
		t.note.Hide()
	}

	if signingIn {
		// Entra can show an error page and never come back: let the user
		// stop waiting rather than leave the menu stuck for minutes.
		t.signIn.SetTitle("Cancel sign-in")
		t.signIn.Enable()
		t.signInOther.Hide()
	} else if _, err := t.signInOptions(); err != nil {
		if errors.Is(err, errNoSettings) {
			// Clicking opens Settings first.
			t.signIn.SetTitle("Sign in… (set up first)")
			t.signIn.Enable()
			t.signInOther.Hide()
		} else {
			// Say what's wrong; clicking again can't help until it's fixed.
			t.signIn.SetTitle("Sign in… (" + shorten(err.Error()) + ")")
			t.signIn.Disable()
			t.signInOther.Hide()
		}
	} else {
		title := "Sign in again…"
		if v.SignInNeeded {
			title = "Sign in…"
		}
		t.signIn.SetTitle(title)
		t.signIn.Enable()
		// Always there, signed in or not: the way out when the browser's
		// session holds an account that can't be used.
		t.signInOther.Show()
		t.signInOther.Enable()
	}
	if v.SignedIn && running && !signingIn {
		t.signOut.Show()
		t.signOut.Enable()
	} else {
		t.signOut.Hide()
	}
	if t.isLocked {
		t.lock.SetTitle("Unlock")
		t.lock.SetTooltip("Answer SSH logins and sudo requests again")
	} else {
		t.lock.SetTitle(lockTitle)
		t.lock.SetTooltip(lockHint)
	}
	if running {
		t.lock.Show()
	} else {
		t.lock.Hide()
	}
	if pm := privilegedMenu(st, running, privilegedRole(), time.Now()); pm.show && !t.privilegedRefused() {
		t.priv.Show()
		if pm.on {
			t.privOff.Show()
		} else {
			t.privOff.Hide()
		}
	} else {
		t.priv.Hide()
	}
	t.showKeys(running)
	t.showHosts(running)
	if inProcess && v.Kind != tray.KindStopped && !v.SignInNeeded {
		t.renew.Show()
		t.renew.Enable()
	} else {
		t.renew.Hide() // another process's agent renews by itself; or it can't help
	}
}

// The Lock item, while unlocked.
const (
	lockTitle = "Lock"
	lockHint  = "Offer no keys and reject SSH logins and sudo requests until you unlock"
)

// maxKeySlots is how many added keys the tray's menu lists.
const maxKeySlots = 12

// locked reports whether this process's agent is locked (ssh-add -x).
func (t *trayApp) locked() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.renewer != nil && t.renewer.Agent != nil && t.renewer.Agent.Locked()
}

// showKeys lists the agent's added keys in the Added keys menu, which is
// hidden while there are none.
func (t *trayApp) showKeys(running bool) {
	var added []tray.AddedKey
	if running {
		if keys, err := t.agentKeys(); err == nil {
			added = tray.AddedKeys(keys)
		}
	}
	t.shownKeys = t.shownKeys[:0]
	if len(added) == 0 {
		t.keysMenu.Hide()
		return
	}
	t.keysMenu.SetTitle(fmt.Sprintf("Added keys (%d)", len(added)))
	for i, item := range t.keySlots {
		if i < len(added) {
			item.SetTitle(added[i].Title)
			item.SetTooltip(added[i].Tooltip)
			item.Show()
			t.shownKeys = append(t.shownKeys, added[i].Key)
		} else {
			item.Hide()
		}
	}
	if more := len(added) - len(t.keySlots); more > 0 {
		t.keysMore.SetTitle(fmt.Sprintf("and %d more: ssh-add -l lists them", more))
		t.keysMore.Show()
	} else {
		t.keysMore.Hide()
	}
	t.keysMenu.Show()
}

// maxHostSlots is how many hosts allowed for a while the menu lists.
const maxHostSlots = 12

// showHosts lists the hosts allowed for a while in the Allowed hosts menu,
// which is hidden while there are none.
func (t *trayApp) showHosts(running bool) {
	var grants []hostGrantInfo
	if running {
		grants, _ = hostGrants(t.g, "")
	}
	t.showGrants(grants)
}

func (t *trayApp) showGrants(grants []hostGrantInfo) {
	t.shownGrants = t.shownGrants[:0]
	if len(grants) == 0 {
		t.hostsMenu.Hide()
		return
	}
	now := time.Now()
	t.hostsMenu.SetTitle(fmt.Sprintf("Allowed hosts (%d)", len(grants)))
	for i, item := range t.hostSlots {
		if i < len(grants) {
			item.SetTitle(grants[i].title(now))
			item.SetTooltip(grants[i].detail() + ". Click to ask again.")
			item.Show()
			t.shownGrants = append(t.shownGrants, grants[i].ID)
		} else {
			item.Hide()
		}
	}
	if more := len(grants) - len(t.hostSlots); more > 0 {
		t.hostsMore.SetTitle(fmt.Sprintf("and %d more: shoossh hosts lists them", more))
		t.hostsMore.Show()
	} else {
		t.hostsMore.Hide()
	}
	t.hostsMenu.Show()
}

// forgetHost stops allowing the host in slot i, or every host for -1.
func (t *trayApp) forgetHost(i int) {
	id := "all"
	if i >= 0 {
		if i >= len(t.shownGrants) {
			return // the menu changed under the click
		}
		id = t.shownGrants[i]
	}
	grants, err := hostGrants(t.g, id)
	if err != nil {
		t.logger.Printf("forget host: %v", err)
	}
	t.showGrants(grants)
}

// agentKeys lists the keys the agent offers. It asks on the control
// socket, so the agent can tell it from ssh asking, which it logs while the
// screen is locked.
func (t *trayApp) agentKeys() ([]*sshagent.Key, error) {
	conn, err := agent.Dial(controlAddressFor(t.g))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return sshagent.NewClient(conn).List()
}

// removeKey removes the key in slot i from the agent, or all added keys
// for -1.
func (t *trayApp) removeKey(i int) {
	if i >= len(t.shownKeys) {
		return // the menu changed under the click
	}
	conn, err := agent.Dial(t.agentAddress())
	if err != nil {
		t.logger.Printf("remove key: %v", err)
		return
	}
	defer conn.Close()
	c := sshagent.NewClient(conn)
	if i < 0 {
		err = c.RemoveAll()
	} else {
		err = c.Remove(t.shownKeys[i])
	}
	if err != nil {
		t.logger.Printf("remove key: %v", err)
	}
}

// privDurations are the tray's choices for how long privileged access
// stays on.
var privDurations = []struct {
	label string
	d     time.Duration
}{
	{"15 minutes", 15 * time.Minute},
	{"1 hour", time.Hour},
	{"4 hours", 4 * time.Hour},
}

// forwardClicks sends v on out for every click on in, so one select case
// can serve several menu items.
func forwardClicks[T any](ctx context.Context, in <-chan struct{}, out chan<- T, v T) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-in:
			select {
			case out <- v:
			case <-ctx.Done():
				return
			}
		}
	}
}

type privMenu struct{ show, on bool }

// privilegedRefused reports whether the privileged_requests setting refuses
// privileged requests, so switching privileged access on would do nothing.
func (t *trayApp) privilegedRefused() bool {
	r, _ := settings.Load(t.g.dir)
	return r.PrivilegedRequests == settings.PrivilegedDeny
}

// privilegedMenu decides the Privileged access item: shown only while the
// agent runs with a certificate whose token holds the privileged role.
func privilegedMenu(st *agent.Status, running bool, role string, now time.Time) privMenu {
	if st == nil || !running || st.State != agent.StateOK || !holdsRole(st.Roles, role) {
		return privMenu{}
	}
	if u := st.PrivilegedUntil; !u.IsZero() && now.Before(u) {
		return privMenu{show: true, on: true}
	}
	return privMenu{show: true}
}

// autoAction is what a tray whose agent needs a sign-in does by itself.
type autoAction int

const (
	autoNothing      autoAction = iota // the settings are unusable: the menu says why
	autoOpenSettings                   // nothing set up: open Settings
	autoWait                           // nothing set up, but quiet: wait to be asked
	autoSignIn                         // set up: sign in
)

// autoStart decides autoAction from signInOptions' error and
// --quiet-until-set-up.
func autoStart(settingsErr error, quiet bool) autoAction {
	switch {
	case settingsErr == nil:
		return autoSignIn
	case !errors.Is(settingsErr, errNoSettings):
		return autoNothing
	case quiet:
		return autoWait
	default:
		return autoOpenSettings
	}
}

// errNoSettings: there's no tenant, client ID or API scope yet, so signing
// in starts with the Settings page.
var errNoSettings = errors.New("no sign-in settings yet")

// signInOptions takes the tenant, app and API scope from the settings
// (policy, the user's own, the installer's, the environment), and nowhere
// else: the last sign-in's aren't used, so that Settings shows what's in use
// and a new computer behaves the same. The key stays where it is.
func (t *trayApp) signInOptions() (signInOptions, error) {
	r, _ := settings.Load(t.g.dir)
	if r.Unsafe != nil {
		return signInOptions{}, r.Unsafe
	}
	if !r.Complete() {
		return signInOptions{}, errNoSettings
	}
	tenant, clientID, scopes := r.Tenant, r.ClientID, []string{r.APIScope}
	hint := ""
	if last := session.LastAccount(t.g.dir); last != nil {
		hint = last.Username
	}
	sch, err := entra.ParseScheme(envOr("SHOOSSH_SCHEME", "shr"))
	if err != nil {
		return signInOptions{}, err
	}
	store := keystore.StoreAuto
	if k, err := keystore.Open(t.g.dir); err == nil {
		store = k.Store
	}
	prompt := t.prompt()
	if prompt != entra.PromptAuto {
		hint = "" // the account chooser: let the user pick any account
	}
	return signInOptions{
		// No forced account picker: the browser's existing Entra session can
		// sign the user straight back in, as happens after every restart.
		// The hint names the account last signed in with, which can only be
		// one that worked, so Entra needn't ask when the browser holds more.
		tenant: tenant, clientID: clientID, scheme: sch, prompt: prompt,
		loginHint: hint,
		store:     store, apiScopes: scopes, browser: true, out: t.logger.Writer(),
		redirectPort: envPort(),
	}, nil
}

func (t *trayApp) startSignIn() { t.beginSignIn(false, false) }

// awayFromScreen reports whether an automatic sign-in should wait for the
// user to unlock the computer.
func (t *trayApp) awayFromScreen() bool {
	if !silentAllowed(t.g.dir) {
		return false
	}
	locked, err := screenLocked()
	return err == nil && locked
}

// signInSilently has the agent sign in without the browser. If it can't,
// it returns the scopes for a browser sign-in without a refresh token, or
// nil for one with.
func (t *trayApp) signInSilently(ctx context.Context, opts signInOptions, auto bool) (done bool, noRefresh []string, err error) {
	if agent.Ping(t.agentAddress()) != nil {
		// A new computer: the agent needs a key before it can start.
		if _, _, _, err := keystore.OpenOrCreate(t.g.dir, opts.store); err != nil {
			return false, nil, err
		}
		t.restartAgent()
	}
	reply, err := silentFromAgent(ctx, t.g, !auto)
	if ctx.Err() != nil {
		return false, nil, ctx.Err()
	}
	if err != nil {
		t.logger.Printf("sign in silently: %v", err)
		return false, nil, nil
	}
	if reply.SignedIn {
		t.logger.Printf("signed in through Windows")
		return true, nil, nil
	}
	t.logger.Printf("signing in in the browser: %s", reply.Reason)
	return false, reply.browserScopes(opts.apiScopes[0]), nil
}

// restartAgent starts this process's agent now, if none is running, rather
// than at the next retry.
func (t *trayApp) restartAgent() {
	t.mu.Lock()
	t.lastStart = time.Time{}
	t.mu.Unlock()
	t.superviseAgent()
}

// stopSignIn cancels the sign-in under way, and reports whether there was one.
func (t *trayApp) stopSignIn() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.signingIn || t.cancelSignIn == nil {
		return false
	}
	t.cancelSignIn()
	t.logger.Printf("sign-in cancelled")
	return true
}

// beginSignIn starts a sign-in: silently if it can, and otherwise in the
// browser. choose asks Entra for the account chooser, so it's always in the
// browser, and brings a refresh token, as the account may not be Windows'.
// auto means nobody asked for it just now.
func (t *trayApp) beginSignIn(choose, auto bool) {
	opts, err := t.signInOptions()
	if choose {
		opts.prompt, opts.loginHint = "select_account", ""
	}
	t.mu.Lock()
	if t.signingIn {
		t.mu.Unlock()
		return
	}
	if errors.Is(err, errNoSettings) {
		// Nothing to sign in with yet: ask for it first.
		t.mu.Unlock()
		t.settings.open()
		return
	}
	if err != nil {
		t.signInError = err.Error()
		t.mu.Unlock()
		return
	}
	silent := !choose && silentAllowed(t.g.dir)
	t.signingIn, t.signInError, t.inBrowser = true, "", !silent
	t.signInUntil = time.Now().Add(traySignInLimit)
	t.mu.Unlock()
	t.logger.Printf("signing in")
	t.poke() // show it now: an automatic sign-in starts from refresh itself

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		ctx, cancel := context.WithTimeout(t.ctx, traySignInLimit)
		defer cancel()
		t.mu.Lock()
		t.cancelSignIn = cancel
		t.mu.Unlock()
		var s *session.Session
		var in browserTokens
		var err error
		done := false
		if silent {
			done, opts.noRefresh, err = t.signInSilently(ctx, opts, auto)
		}
		if !done && err == nil {
			if silent {
				t.mu.Lock()
				t.inBrowser = true
				t.mu.Unlock()
				t.poke()
				// Not on a computer that can't sign in silently, where the
				// browser opens at each start as it always has.
				st, _ := agent.ReadStatus(t.g.agentStatusPath())
				if auto && (opts.noRefresh != nil || st != nil && st.Silent) {
					notifyUser("shoossh needs you to sign in", "Finish signing in in your browser, to keep SSH logins working.")
				}
			}
			s, _, in, err = signIn(ctx, t.g, opts)
		}
		if !done && err == nil && agent.Ping(t.agentAddress()) != nil {
			// The first sign-in made the key the agent needs: start it now
			// rather than at the next retry, to hand it the sign-in.
			t.restartAgent()
		}
		if !done && err == nil {
			// The agent, in this process or another, keeps the sign-in in
			// memory; nothing writes it to disk.
			err = in.handToAgent(t.g, s)
		}
		t.mu.Lock()
		t.signingIn, t.cancelSignIn = false, nil
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				err = errors.New("timed out waiting for the browser")
			} else if errors.Is(err, context.Canceled) && t.ctx.Err() == nil {
				err = errors.New("cancelled")
			}
			t.signInError = shorten(err.Error())
			t.signInFailed = true
			t.logger.Printf("sign-in failed: %v", err)
		} else {
			t.agentErr = nil
			t.signInFailed = false
		}
		t.mu.Unlock()
		t.poke()
	}()
}

func shorten(s string) string {
	const max = 80
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func (g *globalFlags) trayLogPath() string { return filepath.Join(g.dir, "tray.log") }

// openTrayLog logs to tray.log, and to stderr when there is one. The log is
// started afresh when it passes trayLogMax, keeping one old copy.
func openTrayLog(g *globalFlags, stderr io.Writer) (*log.Logger, func(), error) {
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return nil, nil, err
	}
	path := g.trayLogPath()
	if info, err := os.Stat(path); err == nil && info.Size() > trayLogMax {
		_ = os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open log: %w", err)
	}
	return log.New(bestEffort{f, stderr}, "shoossh tray: ", log.LstdFlags), func() { _ = f.Close() }, nil
}

// bestEffort writes to every writer, ignoring failures: a GUI build on
// Windows has no usable stderr.
type bestEffort []io.Writer

func (w bestEffort) Write(p []byte) (int, error) {
	for _, x := range w {
		_, _ = x.Write(p)
	}
	return len(p), nil
}

// setDot shows d beside item, if it changed.
func (t *trayApp) setDot(item *systray.MenuItem, shown *tray.Dot, d tray.Dot) {
	if *shown == d && t.dotsSet {
		return
	}
	*shown = d
	item.SetIcon(dotIcon(d))
	t.dotsSet = true
}

// prompt is the sign-in's OIDC prompt: none normally, so the browser's
// Microsoft session signs the user straight back in; but after signing
// out, ask which account to use, or signing out would be undone silently;
// and after a failed sign-in, or the browser's session, if it is another
// account, would be used again and again.
func (t *trayApp) prompt() string {
	t.mu.Lock()
	failed := t.signInFailed
	t.mu.Unlock()
	if failed {
		return "select_account"
	}
	if st, err := agent.ReadStatus(t.g.agentStatusPath()); err == nil && st.State == agent.StateSignedOut {
		return "select_account"
	}
	return entra.PromptAuto
}

// menuItemID is item's ID in the tray library, which doesn't export it
// but includes it in item.String(), as "MenuItem[7, …". 0 means unknown.
func menuItemID(item *systray.MenuItem) uint32 {
	return parseMenuItemID(item.String())
}

func parseMenuItemID(s string) uint32 {
	var id uint32
	if _, err := fmt.Sscanf(s, "MenuItem[%d,", &id); err != nil {
		return 0
	}
	return id
}
