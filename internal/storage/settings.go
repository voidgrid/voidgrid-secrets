package storage

import (
	"context"
	"fmt"
	"strconv"

	"github.com/voidgrid/voidgrid-secrets/internal/model"
)

const (
	timeZoneKey          = "time_zone"
	auditRetentionKey    = "audit_retention_days"
	sessionHoursKey      = "session_hours"
	defaultPermissionKey = "default_permission"
)

// SettingsRepo stores the choices made on the settings page.
type SettingsRepo struct {
	db *DB
}

// NewSettingsRepo returns a SettingsRepo backed by db.
func NewSettingsRepo(db *DB) *SettingsRepo {
	return &SettingsRepo{db: db}
}

// Get returns the saved settings, with the default for anything not saved
// or unreadable.
func (r *SettingsRepo) Get(ctx context.Context) (model.Settings, error) {
	s := model.DefaultSettings()
	qr, err := r.db.queryString(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return s, fmt.Errorf("storage: read settings: %w", err)
	}
	for qr.Next() {
		var key, value string
		if err := qr.Scan(&key, &value); err != nil {
			return s, fmt.Errorf("storage: scan setting: %w", err)
		}
		n, numErr := strconv.Atoi(value)
		positive := numErr == nil && n > 0
		switch {
		case key == timeZoneKey && value != "":
			s.TimeZone = value
		case key == auditRetentionKey && positive:
			s.AuditRetentionDays = n
		case key == sessionHoursKey && positive:
			s.SessionHours = n
		case key == defaultPermissionKey && (value == "read" || value == "write"):
			s.DefaultPermission = value
		}
	}
	return s, nil
}

// Save stores every setting, all or nothing.
func (r *SettingsRepo) Save(ctx context.Context, s model.Settings) error {
	var stmts []Statement
	for _, kv := range [][2]string{
		{timeZoneKey, s.TimeZone},
		{auditRetentionKey, strconv.Itoa(s.AuditRetentionDays)},
		{sessionHoursKey, strconv.Itoa(s.SessionHours)},
		{defaultPermissionKey, s.DefaultPermission},
	} {
		stmts = append(stmts, Statement{
			Query:     `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			Arguments: []interface{}{kv[0], kv[1]},
		})
	}
	results, err := r.db.write(ctx, stmts)
	return writeErrAll("save settings", results, err)
}
