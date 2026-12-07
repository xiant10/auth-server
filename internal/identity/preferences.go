package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Preferences are how a person likes every t10 app to look and greet them. An empty
// field means they haven't chosen.
type Preferences struct {
	// Language is the one their apps show, which the deployment may have fixed.
	Language string `json:"language,omitempty"`
	Theme    string `json:"theme,omitempty"`
	// Greeting is how an agent greets them when they start a call: personal,
	// simple or off. See agent-ti's docs/greeting.md.
	Greeting string `json:"greeting,omitempty"`
	// StartApp is where they start after signing in: a module with an app,
	// "workbench", or empty for their workspace's default.
	StartApp string `json:"start_app"`
	// Languages are the ones the deployment offers, its default first. Read only.
	Languages []string `json:"languages,omitempty"`
}

// ErrInvalidPreference is a language, theme or greeting no app knows.
var ErrInvalidPreference = errors.New("invalid preference")

// ErrLanguageNotOffered is a language t10 has that this deployment doesn't offer.
var ErrLanguageNotOffered = errors.New("language not offered")

func validPreferences(p Preferences) bool {
	if p.Language != "" && !slices.Contains(Languages, p.Language) {
		return false
	}
	switch p.Theme {
	case "", "system", "light", "dark":
	default:
		return false
	}
	switch p.Greeting {
	case "", "personal", "simple", "off":
	default:
		return false
	}
	return true
}

// GetPreferences reads a person's language, theme and greeting. A saved language
// the deployment no longer offers is kept, and reads as no choice, so offering it
// again gives it back.
func (s *Service) GetPreferences(ctx context.Context, userID string) (Preferences, error) {
	var p Preferences
	err := s.pool.QueryRow(ctx, "SELECT language, theme, greeting, start_app FROM auth.users WHERE id = $1", userID).Scan(&p.Language, &p.Theme, &p.Greeting, &p.StartApp)
	if err != nil {
		return Preferences{}, fmt.Errorf("read preferences: %w", err)
	}
	return s.offered(p), nil
}

func (s *Service) offered(p Preferences) Preferences {
	p.Language = s.effectiveLanguage(p.Language)
	p.Languages = s.Languages()
	return p
}

// SetPreferences changes the fields given and keeps the rest. They aren't audited:
// how a page looks grants nothing.
func (s *Service) SetPreferences(ctx context.Context, userID string, change Preferences) (Preferences, error) {
	if !validPreferences(change) {
		return Preferences{}, ErrInvalidPreference
	}
	if change.Language != "" && !slices.Contains(s.languages, change.Language) {
		return Preferences{}, ErrLanguageNotOffered
	}
	var p Preferences
	err := s.pool.QueryRow(ctx, `UPDATE auth.users
		SET language = CASE WHEN $2 = '' THEN language ELSE $2 END,
		    theme = CASE WHEN $3 = '' THEN theme ELSE $3 END,
		    greeting = CASE WHEN $4 = '' THEN greeting ELSE $4 END
		WHERE id = $1
		RETURNING language, theme, greeting, start_app`, userID, change.Language, change.Theme, change.Greeting).Scan(&p.Language, &p.Theme, &p.Greeting, &p.StartApp)
	if err != nil {
		return Preferences{}, fmt.Errorf("update preferences: %w", err)
	}
	return s.offered(p), nil
}

// SetStartApp saves where a person starts after signing in; empty clears it. The
// caller checks it against the catalog, which this package doesn't know.
func (s *Service) SetStartApp(ctx context.Context, userID, app string) error {
	if _, err := s.pool.Exec(ctx, "UPDATE auth.users SET start_app = $2 WHERE id = $1", userID, app); err != nil {
		return fmt.Errorf("update start app: %w", err)
	}
	return nil
}

// StartApp reads a person's own start app, empty if they haven't chosen.
func (s *Service) StartApp(ctx context.Context, userID string) (string, error) {
	var app string
	if err := s.pool.QueryRow(ctx, "SELECT start_app FROM auth.users WHERE id = $1", userID).Scan(&app); err != nil {
		return "", fmt.Errorf("read start app: %w", err)
	}
	return app, nil
}
