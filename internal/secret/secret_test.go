package secret

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
)

func TestFileKeyIsRedacted(t *testing.T) {
	raw := []byte("0123456789abcdef")
	k, err := NewFileKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	log.New(&logged, "", 0).Printf("%v %+v %#v %s %q %x", k, k, k, k, k, k)
	outputs := []string{
		fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %q %x %X %d", k, k, k, k, k, k, k, k),
		fmt.Sprintf("%v", struct{ K FileKey }{k}), fmt.Sprintf("%+v", &struct{ K FileKey }{k}),
		fmt.Sprint(errors.New("x"), k), logged.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, string(raw)) || strings.Contains(out, hex.EncodeToString(raw)) {
			t.Errorf("file key leaked: %q", out)
		}
	}
	if _, err := json.Marshal(map[string]any{"k": k}); err == nil {
		t.Error("json.Marshal of a FileKey should fail")
	}
	if string(k.ExposeForAge()) != string(raw) {
		t.Error("ExposeForAge should return the key")
	}
	if _, err := NewFileKey(raw[:15]); err == nil {
		t.Error("short file key should be refused")
	}
}

func TestTextIsRedacted(t *testing.T) {
	s := NewText("cks_very-secret")
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%#v %q %x", s, s, s)} {
		if strings.Contains(out, "very-secret") || strings.Contains(out, hex.EncodeToString([]byte("very-secret"))) {
			t.Errorf("token leaked: %q", out)
		}
	}
	if _, err := json.Marshal(s); err == nil {
		t.Error("json.Marshal of a Text should fail")
	}
}
