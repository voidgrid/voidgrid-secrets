package model

// Settings are the choices made on the web UI's settings page.
type Settings struct {
	// TimeZone is the zone times are shown in and expiry dates follow.
	TimeZone string
	// AuditRetentionDays is how long audit entries are kept.
	AuditRetentionDays int
	// SessionHours is how long a web sign-in lasts.
	SessionHours int
	// DefaultPermission is preselected when giving a token a secret.
	DefaultPermission string
}

// DefaultSettings apply until something else is saved.
func DefaultSettings() Settings {
	return Settings{TimeZone: "UTC", AuditRetentionDays: 14, SessionHours: 24, DefaultPermission: "read"}
}
