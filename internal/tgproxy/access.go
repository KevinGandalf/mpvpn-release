package tgproxy

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Accesses of the WEB side in the admin database, encrypted like the other
// secrets. The link of an access is shown once, when it is created.
const (
	accessSecret = "tg_web_access"
	pathSecret   = "tg_web_path"
	maxAccesses  = 100
)

// Store is the admin database.
type Store interface {
	GetSecret(key string) (string, error)
	SetSecret(key, value string) error
}

// Entry is a stored access.
type Entry struct {
	Name    string    `json:"name"`
	Key     []byte    `json:"key"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitzero"`
}

var nameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,31}$`)

// Entries lists the accesses.
func Entries(db Store) ([]Entry, error) {
	v, err := db.GetSecret(accessSecret)
	if err != nil || v == "" {
		return nil, err
	}
	var l []Entry
	return l, json.Unmarshal([]byte(v), &l)
}

func saveEntries(db Store, l []Entry) error {
	if len(l) == 0 {
		return db.SetSecret(accessSecret, "")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return db.SetSecret(accessSecret, string(b))
}

// AddEntry creates an access; days 0 = without an end.
func AddEntry(db Store, name string, days int) (Entry, error) {
	name = strings.TrimSpace(name)
	if !nameRE.MatchString(name) {
		return Entry{}, errors.New("name: 1 to 32 letters, digits, spaces, dots or dashes")
	}
	if days < 0 || days > 3650 {
		return Entry{}, errors.New("days: 0 (no end) to 3650")
	}
	l, err := Entries(db)
	if err != nil {
		return Entry{}, err // never overwrite a list that cannot be read
	}
	for _, e := range l {
		if strings.EqualFold(e.Name, name) {
			return Entry{}, errors.New("this name already exists")
		}
	}
	if len(l) >= maxAccesses {
		return Entry{}, errors.New("too many accesses")
	}
	e := Entry{Name: name, Key: make([]byte, SecretLen), Created: time.Now().UTC().Truncate(time.Second)}
	_, _ = rand.Read(e.Key)
	if days > 0 {
		e.Expires = e.Created.AddDate(0, 0, days)
	}
	return e, saveEntries(db, append(l, e))
}

// RemoveEntry deletes an access.
func RemoveEntry(db Store, name string) error {
	l, err := Entries(db)
	if err != nil {
		return err
	}
	for i, e := range l {
		if e.Name == name {
			return saveEntries(db, append(l[:i:i], l[i+1:]...))
		}
	}
	return errors.New("no such access")
}

// Path returns the secret base path, creating it on first use.
func Path(db Store) (string, error) {
	p, err := db.GetSecret(pathSecret)
	if err != nil || ValidPath(p) {
		return p, err
	}
	p = NewPath()
	return p, db.SetSecret(pathSecret, p)
}
