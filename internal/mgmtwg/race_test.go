package mgmtwg

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// The service (after -set rw_wg=yes) and the shell (-rw-add) may both be the
// first to need the server key: a device file with another key never connects.
func TestServerKeyIsCreatedOnce(t *testing.T) {
	for round := 0; round < 3; round++ {
		path := filepath.Join(t.TempDir(), "a.db")
		var dbs []*store.Store
		for i := 0; i < 4; i++ {
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMasterKey(make([]byte, 32))
			dbs = append(dbs, db)
		}
		keys := make([]string, len(dbs))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, db := range dbs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				var err error
				if keys[i], err = rwSpace.serverKey(db); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		stored, _ := dbs[0].GetSecret(rwSpace.key)
		for i, k := range keys {
			if k == "" || k != stored {
				t.Fatalf("round %d: caller %d got another key than the stored one", round, i)
			}
		}
	}
}
