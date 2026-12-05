package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset. A
// secret setting (secretSettingKeys) is decrypted.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if c, secret := secretSetting(key); secret {
		if value, err = openSecret(c, value); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// sealSetting encrypts the value of a secret setting; other values pass as is.
func sealSetting(key, value string) (string, error) {
	if c, secret := secretSetting(key); secret {
		return sealSecret(c, value)
	}
	return value, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	value, err := sealSetting(key, value)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InsertSettingIfAbsent writes only when the key does not exist yet; an existing key is
// kept as-is and inserted=false is returned.
// For keys like auth.password_hash that "may only be set on first run": the judgment rests
// on the database primary-key constraint. A caller doing GetSetting-then-write is just a
// fast-fail path — on a read error or a concurrent race, the existing value will not be
// silently overwritten by ON CONFLICT DO UPDATE.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	if value, err = sealSetting(key, value); err != nil {
		return false, err
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RotatePassword stores hash as the password of the local user userID,
// increments the monotonic password version and revokes every session of the
// user, in one transaction. A failure leaves all of it unchanged. The
// returned version is the value new sessions must carry. ErrUserInvalid: no
// such local user.
func (d *DB) RotatePassword(userID int64, hash, versionKey string) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1 AND source='local'`, userID, hash)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, fmt.Errorf("%w: no local user %d", ErrUserInvalid, userID)
	}
	n, err := bumpPasswordVersion(tx, versionKey)
	if err != nil {
		return 0, err
	}
	if err := revokeSessionsOf(tx, userID); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// InsertPassword sets the password of the local user username (any letter
// case) only when it has none, and in the same transaction increments the
// password version and revokes the user's sessions. The version is 1 on a new
// install, or the stored version plus one when a version row is left from an
// earlier password (its hash was removed, for example by hand to run the
// first-time setup again). The version never goes back, so a token bound to an
// earlier password, which may have no session row to revoke, is not accepted
// again. inserted is false when the user already has a password; nothing is
// written then. ErrUserInvalid: no such local user.
func (d *DB) InsertPassword(username, hash, versionKey string) (version int64, inserted bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var id int64
	var has bool
	err = tx.QueryRow(`SELECT id, password_hash IS NOT NULL FROM users
WHERE lower(username)=lower($1) AND source='local' FOR UPDATE`, username).Scan(&id, &has)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, fmt.Errorf("%w: no local user %q", ErrUserInvalid, username)
	}
	if err != nil || has {
		return 0, false, err
	}
	// The row is locked, and the update checks again that it has no hash.
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1 AND password_hash IS NULL`, id, hash)
	if err != nil {
		return 0, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, false, err
	}
	if version, err = bumpPasswordVersion(tx, versionKey); err != nil {
		return 0, false, err
	}
	if err := revokeSessionsOf(tx, id); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return version, true, nil
}

// MovePasswordSetting moves a password hash from the setting hashKey onto the
// local user username (any letter case) and deletes the setting, in one
// transaction. Releases before the users table kept the ARTEX password there.
// The hash replaces the user's: only those releases, or a reset-password.sh
// from them, write the setting, so it is newer than the row. moved is false
// when the setting is absent, or empty (it is deleted then). ErrUserInvalid:
// no such local user; the setting is kept.
func (d *DB) MovePasswordSetting(hashKey, username string) (moved bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var hash string
	err = tx.QueryRow(`DELETE FROM settings WHERE key=$1 RETURNING value`, hashKey).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if hash != "" {
		res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now()
WHERE lower(username)=lower($1) AND source='local'`, username, hash)
		if err != nil {
			return false, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return false, err
		} else if n == 0 {
			return false, fmt.Errorf("%w: no local user %q", ErrUserInvalid, username)
		}
	}
	return hash != "", tx.Commit()
}

// bumpPasswordVersion increments the password version in tx, starting at 1,
// and returns the new value.
func bumpPasswordVersion(tx *sql.Tx, versionKey string) (int64, error) {
	var raw string
	if err := tx.QueryRow(`
INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE
SET value = (settings.value::bigint + 1)::text, updated_at = now()
RETURNING value`, versionKey).Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// revokeSessionsOf revokes every active session of the user inside tx.
func revokeSessionsOf(tx *sql.Tx, userID int64) error {
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
