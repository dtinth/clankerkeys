package session

import (
	"os"
	"testing"
	"time"

	"github.com/dtinth/clankerkeys/internal/identity"
	"github.com/dtinth/clankerkeys/internal/protocol"
	"github.com/dtinth/clankerkeys/internal/secret"
)

func TestSaveLoad(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	target, _ := identity.New("alpha", "https://keys.example.com")
	key, _ := protocol.GenerateSigningKey()
	in := Session{Target: target, SessionID: "abc", Token: secret.NewText("cks_x"), Key: key,
		VerificationCode: "ABCD-EFGH", CreatedAt: time.Unix(1, 0).UTC()}
	path, err := Save(in)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("session file mode %v, want 0600", st.Mode().Perm())
	}
	out, err := Load(target)
	if err != nil {
		t.Fatal(err)
	}
	if out.Token.ExposeForStorage() != "cks_x" || out.Key.PublicBase64() != key.PublicBase64() || out.Target != target {
		t.Errorf("round trip mismatch: %+v", out)
	}
	if err := Delete(target); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(target); err != ErrNotFound {
		t.Errorf("after delete got %v", err)
	}
}
