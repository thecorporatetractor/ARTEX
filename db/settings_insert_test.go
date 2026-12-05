package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// InsertSettingIfAbsent is the fallback guarantee for auth.password_hash: the caller's
// GetSetting check may be defeated by a database error, or preempted by a concurrent
// request (bcrypt takes tens of milliseconds), so the "settable only once" guarantee must
// rest on the primary-key constraint, not on an upper-layer if.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Use a test-only key; never touch the real auth.password_hash in the dev database.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first write should return inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("an existing key should return inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("value was overwritten to %q, should stay %q", got, "first")
	}
}

// testPasswordUser creates a local user with a unique name for a password
// test, deleted at the end with its sessions.
func testPasswordUser(t *testing.T, d *DB, name string) *User {
	t.Helper()
	u, err := d.CreateUser(NewUser{Username: fmt.Sprintf("%s-%d", name, time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	return u
}

func userHash(t *testing.T, d *DB, id int64) string {
	t.Helper()
	u, err := d.GetUserByID(id)
	if err != nil || u == nil {
		t.Fatalf("user %d: %v, %v", id, u, err)
	}
	return u.PasswordHash
}

// A version row that cannot increment must roll the hash write back with it.
func TestRotatePasswordRollsBackHashWhenVersionCannotIncrement(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "rotate")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.rotate_version.%d", stamp)
	freshKey := fmt.Sprintf("test.rotate_fresh.%d", stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, versionKey, freshKey) })
	if _, err := d.SetUserPassword(u.ID, "old-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(versionKey, "not-a-number"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RotatePassword(u.ID, "new-hash", versionKey); err == nil {
		t.Fatal("increment of a non-numeric version should fail")
	}
	if got := userHash(t, d, u.ID); got != "old-hash" {
		t.Fatalf("hash=%q, want the previous hash", got)
	}
	ver, _, err := d.GetSetting(versionKey)
	if err != nil || ver != "not-a-number" {
		t.Fatalf("version=%q err=%v, want the previous value", ver, err)
	}

	n, err := d.RotatePassword(u.ID, "new-hash", freshKey)
	if err != nil || n != 1 || userHash(t, d, u.ID) != "new-hash" {
		t.Fatalf("first rotation: version=%d err=%v, want 1 and the new hash", n, err)
	}
	n, err = d.RotatePassword(u.ID, "newer-hash", freshKey)
	if err != nil || n != 2 {
		t.Fatalf("second version=%d err=%v, want 2", n, err)
	}
	if _, err := d.RotatePassword(-1, "x", freshKey); !errors.Is(err, ErrUserInvalid) {
		t.Errorf("RotatePassword of a missing user: %v, want ErrUserInvalid", err)
	}
}

// RotatePassword and InsertPassword revoke the user's sessions in their
// transaction, and no one else's; InsertPassword finds the user in any
// letter case.
func TestPasswordWritesRevokeUserSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "Rotate-User")
	other := testPasswordUser(t, d, "Rotate-Other")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.revoke_version.%d", stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, versionKey) })

	newSession := func(userID int64, id string) {
		t.Helper()
		if _, err := d.CreateSession(id, userID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(id string) bool {
		t.Helper()
		s, err := d.GetSession(id)
		if err != nil || s == nil {
			t.Fatalf("session %s: %v, %v", id, s, err)
		}
		return s.RevokedAt != nil
	}

	newSession(u.ID, fmt.Sprintf("init-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("init-other-%d", stamp))
	if _, inserted, err := d.InsertPassword(strings.ToLower(u.Username), "h1", versionKey); err != nil || !inserted {
		t.Fatalf("InsertPassword: inserted=%v err=%v", inserted, err)
	}
	if userHash(t, d, u.ID) != "h1" || userHash(t, d, other.ID) != "" {
		t.Error("InsertPassword did not set exactly the user's password")
	}
	if !revoked(fmt.Sprintf("init-mine-%d", stamp)) || revoked(fmt.Sprintf("init-other-%d", stamp)) {
		t.Error("InsertPassword did not revoke exactly the user's sessions")
	}

	newSession(u.ID, fmt.Sprintf("rot-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("rot-other-%d", stamp))
	if _, err := d.RotatePassword(u.ID, "h2", versionKey); err != nil {
		t.Fatal(err)
	}
	if !revoked(fmt.Sprintf("rot-mine-%d", stamp)) || revoked(fmt.Sprintf("rot-other-%d", stamp)) {
		t.Error("RotatePassword did not revoke exactly the user's sessions")
	}
}

// InsertPassword writes only while the user has no password, and never moves
// the version back: after the hash is removed (to run the first-time setup
// again), the next insert continues from the stored version.
func TestInsertPasswordKeepsVersionIncreasing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "reinit")
	versionKey := fmt.Sprintf("test.reinit_version.%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, versionKey) })

	if v, inserted, err := d.InsertPassword(u.Username, "h1", versionKey); err != nil || !inserted || v != 1 {
		t.Fatalf("first InsertPassword = %d, %v, %v; want 1", v, inserted, err)
	}
	if v, err := d.RotatePassword(u.ID, "h2", versionKey); err != nil || v != 2 {
		t.Fatalf("RotatePassword = %d, %v; want 2", v, err)
	}
	if _, inserted, err := d.InsertPassword(u.Username, "h3", versionKey); err != nil || inserted || userHash(t, d, u.ID) != "h2" {
		t.Fatalf("InsertPassword over a hash: inserted=%v err=%v; want false and the hash kept", inserted, err)
	}
	if _, err := d.SetUserPassword(u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if v, inserted, err := d.InsertPassword(u.Username, "h4", versionKey); err != nil || !inserted || v != 3 {
		t.Fatalf("InsertPassword after the hash was removed = %d, %v, %v; want 3", v, inserted, err)
	}
	if _, _, err := d.InsertPassword(u.Username+"-missing", "h5", versionKey); !errors.Is(err, ErrUserInvalid) {
		t.Errorf("InsertPassword of a missing user: %v, want ErrUserInvalid", err)
	}
}

// Concurrent first-time setups: exactly one sets the password.
func TestInsertPasswordOnlyOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "once")
	versionKey := fmt.Sprintf("test.once_version.%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, versionKey) })
	var wg sync.WaitGroup
	var inserted atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := d.InsertPassword(u.Username, fmt.Sprintf("h%d", i), versionKey)
			if err != nil {
				t.Error(err)
			}
			if ok {
				inserted.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := inserted.Load(); n != 1 {
		t.Errorf("%d setups set the password, want 1", n)
	}
}

// MovePasswordSetting moves a hash from the old setting onto the user, over
// the user's own, and deletes the setting in the same transaction. An empty
// setting is deleted; a missing user keeps the setting.
func TestMovePasswordSetting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "Move")
	hashKey := fmt.Sprintf("test.move_hash.%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, hashKey) })
	setting := func() (string, bool) {
		t.Helper()
		v, ok, err := d.GetSetting(hashKey)
		if err != nil {
			t.Fatal(err)
		}
		return v, ok
	}

	if moved, err := d.MovePasswordSetting(hashKey, u.Username); moved || err != nil {
		t.Fatalf("no setting: moved=%v err=%v", moved, err)
	}
	if _, err := d.SetUserPassword(u.ID, "row-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(hashKey, "setting-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MovePasswordSetting(hashKey, u.Username+"-missing"); !errors.Is(err, ErrUserInvalid) {
		t.Fatalf("missing user: %v, want ErrUserInvalid", err)
	}
	if v, ok := setting(); !ok || v != "setting-hash" {
		t.Fatalf("setting after a failed move = %q, %v; want it kept", v, ok)
	}
	if moved, err := d.MovePasswordSetting(hashKey, strings.ToUpper(u.Username)); !moved || err != nil {
		t.Fatalf("move: moved=%v err=%v", moved, err)
	}
	if got := userHash(t, d, u.ID); got != "setting-hash" {
		t.Errorf("hash after the move = %q, want the setting's", got)
	}
	if _, ok := setting(); ok {
		t.Error("the setting is still there after the move")
	}
	if err := d.SetSetting(hashKey, ""); err != nil {
		t.Fatal(err)
	}
	if moved, err := d.MovePasswordSetting(hashKey, u.Username); moved || err != nil {
		t.Fatalf("empty setting: moved=%v err=%v", moved, err)
	}
	if _, ok := setting(); ok || userHash(t, d, u.ID) != "setting-hash" {
		t.Error("an empty setting must be deleted and leave the user's hash")
	}
}
