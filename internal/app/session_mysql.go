package app

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const coreSessionOwner = "__core_session"
const coreThrottleOwner = "__core_throttle"

func sessionRowKey(id string) string { return "sid_" + id }

func (m *mysqlSessionStore) Load(ctx context.Context, id string) (*Session, error) {
	if !validSessionID(id) {
		return nil, nil
	}
	row, err := m.db.Query("plugin_data").
		Where("plugin", "=", coreSessionOwner).
		Where("scope", "=", "global").
		Where("user_id", "=", 0).
		Where("data_key", "=", sessionRowKey(id)).
		First(ctx, "data_value", "expires_at")
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, nil
	}
	if expires := row.Time("expires_at"); !expires.IsZero() && !expires.After(m.now()) {
		_ = m.Delete(ctx, id)
		return nil, nil
	}
	var sess Session
	if err := json.Unmarshal([]byte(row.Str("data_value")), &sess); err != nil {
		_ = m.Delete(ctx, id)
		return nil, errors.New("corrupt session payload")
	}
	if sess.ID != id || !validSessionID(sess.ID) {
		return nil, nil
	}
	return &sess, nil
}

func (m *mysqlSessionStore) Save(ctx context.Context, sess *Session, expires time.Time) error {
	if sess == nil || !validSessionID(sess.ID) {
		return errors.New("invalid session")
	}
	payload, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	now := m.now()
	_, err = m.db.Query("plugin_data").Upsert(ctx, map[string]any{
		"plugin":     coreSessionOwner,
		"scope":      "global",
		"user_id":    0,
		"data_key":   sessionRowKey(sess.ID),
		"data_value": string(payload),
		"expires_at": expires,
		"created_at": now,
		"updated_at": now,
	}, []string{"data_value", "expires_at", "updated_at"})
	return err
}

func (m *mysqlSessionStore) Delete(ctx context.Context, id string) error {
	if !validSessionID(id) {
		return nil
	}
	_, err := m.db.Query("plugin_data").
		Where("plugin", "=", coreSessionOwner).
		Where("scope", "=", "global").
		Where("user_id", "=", 0).
		Where("data_key", "=", sessionRowKey(id)).
		Delete(ctx)
	return err
}
