package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

const mail = "From: a@example.com\r\nTo: bob@proton.me\r\nSubject: Hi\r\n\r\nthe secret link\r\n"

const (
	protonMX = `{"Status":0,"Answer":[{"type":15,"data":"10 mail.protonmail.ch."}]}`
	otherMX  = `{"Status":0,"Answer":[{"type":15,"data":"1 aspmx.l.google.com."}]}`
)

func gpg(t *testing.T, home, input string, args ...string) string {
	t.Helper()
	command := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--passphrase", ""}, args...)...)
	command.Stdin = strings.NewReader(input)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("gpg %v: %v", args, err)
	}
	return string(output)
}

// keyring makes a key for bob@proton.me.
func keyring(t *testing.T) (home, public string) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("needs gpg")
	}
	// A short path: gpg puts a socket there.
	home, err := os.MkdirTemp("", "g")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	gpg(t, home, "", "--quick-gen-key", "bob@proton.me", "ed25519", "default", "never")
	_, list, _ := strings.Cut(gpg(t, home, "", "--list-keys", "--with-colons"), "fpr:::::::::")
	gpg(t, home, "", "--quick-add-key", list[:40], "cv25519", "encr", "never")
	return home, gpg(t, home, "", "--armor", "--export")
}

// start gives a Sealer that asks this handler, under /dns and /keys.
func start(t *testing.T, handler http.HandlerFunc) *Sealer {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	sealer, err := New(Options{DNSServer: server.URL + "/dns", KeyServer: server.URL + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sealer.Close() })
	return sealer
}

func TestProtonAddress(t *testing.T) {
	home, public := keyring(t)
	var mu sync.Mutex
	requests := 0
	sealer := start(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		if r.URL.Path != "/keys" || r.URL.Query().Get("search") != "bob@proton.me" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		io.WriteString(w, public)
	})
	first, err := sealer.Seal(t.Context(), []byte(mail), "Bob@proton.me")
	if err != nil || first.Status != StatusSealed {
		t.Fatal(first.Status, err)
	}
	text := string(first.Message)
	if strings.Contains(text, "secret") || !strings.HasPrefix(text, "From: a@example.com\r\n") {
		t.Fatal(text)
	}
	begin := strings.Index(text, "-----BEGIN")
	end := begin + strings.Index(text[begin:], "\r\n--sealed-")
	if got := gpg(t, home, text[begin:end], "--decrypt"); got != "Content-Type: text/plain\r\n\r\nthe secret link\r\n" {
		t.Fatalf("%q", got)
	}

	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			again, err := sealer.Seal(context.Background(), []byte(mail), "bob@proton.me")
			// The same bytes would mean random numbers that are not.
			if err != nil || again.Status != StatusSealed || bytes.Equal(again.Message, first.Message) {
				t.Error(again.Status, err)
			}
		})
	}
	group.Wait()
	if requests != 1 {
		t.Errorf("%d requests: the key is not remembered", requests)
	}

	var failure *Error
	if _, err := sealer.Seal(t.Context(), first.Message, "bob@proton.me"); !errors.As(err, &failure) || failure.Code != "already-encrypted" {
		t.Error(err)
	}
	if _, err := sealer.Seal(t.Context(), []byte("hello"), "bob@proton.me"); !errors.As(err, &failure) || failure.Code != "invalid-message" {
		t.Error(err)
	}
	if _, err := sealer.Seal(t.Context(), []byte(mail), "Bob <bob@proton.me>"); !errors.As(err, &failure) || failure.Code != "invalid-address" {
		t.Error(err)
	}
}

func TestOtherOutcomes(t *testing.T) {
	for _, test := range []struct {
		status    Status
		dns, keys string
		code      int
	}{
		{StatusNotProton, otherMX, "", 200},
		{StatusNoKey, protonMX, "No key found", 404},
		{StatusLookupFailed, "<html>", "", 200},
		{StatusLookupFailed, protonMX, "", 302},
		{StatusLookupFailed, protonMX, strings.Repeat("a", 300_000), 200},
	} {
		sealer := start(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/dns" {
				io.WriteString(w, test.dns)
				return
			}
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(test.code)
			io.WriteString(w, test.keys)
		})
		got, err := sealer.Seal(t.Context(), []byte(mail), "ann@example.com")
		if err != nil || got.Status != test.status || string(got.Message) != mail {
			t.Errorf("%s: got %s, %v", test.status, got.Status, err)
		}
	}
}

func TestGivingUpIsNotRemembered(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	sealer := start(t, func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() == nil {
			cancel()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, otherMX)
	})
	if _, err := sealer.Seal(ctx, []byte(mail), "ann@example.com"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got, err := sealer.Seal(t.Context(), []byte(mail), "ann@example.com"); err != nil || got.Status != StatusNotProton {
		t.Fatal(got.Status, err)
	}
}
