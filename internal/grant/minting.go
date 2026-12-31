package grant

// Minting is the key exchanges now running, by the sign-in they are for, so a
// Forget reaches those too: the key of an exchange that began before the sign-in
// ended must not be kept. Callers hold their own lock around every call.
type Minting map[string]*minting

type minting struct {
	running   int
	forgotten bool
}

// Start notes an exchange for owner. done ends it, and reports whether its key
// may be kept.
func (m Minting) Start(owner string) (done func() bool) {
	cur := m[owner]
	if cur == nil {
		cur = &minting{}
		m[owner] = cur
	}
	cur.running++
	return func() bool {
		cur.running--
		if cur.running == 0 && m[owner] == cur {
			delete(m, owner)
		}
		return !cur.forgotten
	}
}

// Forget marks the exchanges running for owner. Those started later are not.
func (m Minting) Forget(owner string) {
	if cur := m[owner]; cur != nil {
		cur.forgotten = true
		delete(m, owner)
	}
}
