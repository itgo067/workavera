package migrations

import (
	"database/sql"
	"errors"
	"os"
	"strings"

	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

const (
	demoUserID       = "workaverademo01"
	demoUserEmail    = "demo@workavera.local"
	demoUserPassword = "workavera"
	demoUserName     = "Demo User"

	initialUserEmailEnv    = "WORKAVERA_INITIAL_USER_EMAIL"
	initialUserPasswordEnv = "WORKAVERA_INITIAL_USER_PASSWORD"
	initialUserNameEnv     = "WORKAVERA_INITIAL_USER_NAME"
)

func init() {
	m.Register(seedDemoUser, removeDemoUser)
}

func seedDemoUser(app core.App) error {
	count, err := app.CountRecords(usersCollectionName)
	if err != nil {
		return err
	}
	if count != 0 {
		return nil
	}

	users, err := app.FindCollectionByNameOrId(usersCollectionName)
	if err != nil {
		return err
	}

	email, password, name := initialUserCredentials()

	record := core.NewRecord(users)
	record.Id = demoUserID
	record.SetEmail(email)
	record.SetPassword(password)
	record.SetVerified(true)
	record.SetEmailVisibility(true)
	record.Set("name", name)

	return app.Save(record)
}

func initialUserCredentials() (email, password, name string) {
	return envOrDefault(initialUserEmailEnv, demoUserEmail),
		envOrDefault(initialUserPasswordEnv, demoUserPassword),
		envOrDefault(initialUserNameEnv, demoUserName)
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func removeDemoUser(app core.App) error {
	record, err := app.FindRecordById(usersCollectionName, demoUserID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	initialEmail, _, _ := initialUserCredentials()
	if record.Email() != demoUserEmail && record.Email() != initialEmail {
		return nil
	}

	return app.Delete(record)
}
