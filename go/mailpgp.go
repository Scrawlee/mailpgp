// Package mailpgp encrypts outgoing mail end to end when its recipient is on
// Proton Mail.
//
// It takes a finished message (RFC 5322), looks for the recipient's key at
// Proton and returns the same message as PGP/MIME. For everyone else the
// message comes back untouched.
package mailpgp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/tetratelabs/wazero/api"
)

const maxAnswer = 256 * 1024

// Status is what happened to a message. All but StatusSealed leave it untouched.
type Status string

const (
	// StatusSealed means encrypted end to end.
	StatusSealed Status = "sealed"
	// StatusNotProton means Proton does not receive the mail of this domain.
	StatusNotProton Status = "not-proton"
	// StatusNoKey means Proton has no usable key for this address.
	StatusNoKey Status = "no-key"
	// StatusLookupFailed means the DNS or the key server did not answer.
	StatusLookupFailed Status = "lookup-failed"
)

// Error is a message or an address that cannot be handled.
type Error struct {
	// Code is invalid-address, invalid-message, already-encrypted,
	// unusable-key or encryption.
	Code    string
	Message string
}

func (e *Error) Error() string { return "mailpgp: " + e.Message }

// Options of a Sealer. The zero value is fine.
type Options struct {
	// DNSServer is a DNS-over-HTTPS server that answers in JSON. Default: Cloudflare's.
	DNSServer string
	// KeyServer defaults to Proton's.
	KeyServer string
	// Transport makes the requests. Default: http.DefaultTransport.
	Transport http.RoundTripper
}

// Sealer seals messages, and remembers the keys it finds: keep one for the
// whole program. It can be used by several goroutines.
type Sealer struct {
	http      http.Client
	mu        sync.Mutex
	directory api.Module
}

// Mail is a message ready to be sent.
type Mail struct {
	// Message is encrypted, or the original one if there was no key.
	Message []byte
	Status  Status
}

// New makes a Sealer.
func New(options Options) (*Sealer, error) {
	directory, err := instantiate()
	if err != nil {
		return nil, fmt.Errorf("mailpgp: %w", err)
	}
	if _, err := call(directory, "configure", []byte(options.DNSServer), []byte(options.KeyServer)); err != nil {
		return nil, err
	}
	return &Sealer{
		http: http.Client{
			Transport:     options.Transport,
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		directory: directory,
	}, nil
}

// Close frees the memory of the Sealer.
func (s *Sealer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.directory.Close(context.Background())
}

// Seal encrypts message if recipient, a bare address, has a key at Proton.
//
// A message is encrypted for one recipient: call it once for each.
func (s *Sealer) Seal(ctx context.Context, message []byte, recipient string) (Mail, error) {
	for {
		var step struct {
			ID                       uint32
			URL, Accept, Key, Status string
		}
		output, err := s.ask("next", []byte(recipient))
		if err != nil {
			return Mail{}, err
		}
		if err := json.Unmarshal(output, &step); err != nil {
			return Mail{}, fmt.Errorf("mailpgp: %w", err)
		}
		if step.Status != "" {
			return Mail{message, Status(step.Status)}, nil
		}
		if step.Key != "" {
			sealed, err := seal(step.Key, message)
			if err != nil {
				return Mail{}, err
			}
			return Mail{sealed, StatusSealed}, nil
		}
		status, body := s.get(ctx, step.URL, step.Accept)
		gaveUp := ctx.Err()
		if gaveUp != nil {
			status = "-" // Says nothing about the server: not to be remembered.
		}
		id := strconv.FormatUint(uint64(step.ID), 10)
		if _, err := s.ask("answer", []byte(id), []byte(status), body); err != nil {
			return Mail{}, err
		}
		if gaveUp != nil {
			return Mail{}, gaveUp
		}
	}
}

func (s *Sealer) ask(name string, parts ...[]byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return call(s.directory, name, parts...)
}

func seal(key string, message []byte) ([]byte, error) {
	// An instance of its own: messages are sealed at the same time, and the
	// memory of a large one is given back.
	module, err := instantiate()
	if err != nil {
		return nil, fmt.Errorf("mailpgp: %w", err)
	}
	defer module.Close(context.Background())
	return call(module, "seal", []byte(key), message)
}

// get returns no status when there is no response.
func (s *Sealer) get(ctx context.Context, url, accept string) (status string, body []byte) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("User-Agent", "mailpgp")
	response, err := s.http.Do(request)
	if err != nil {
		return "", nil
	}
	defer response.Body.Close()
	// One byte more than allowed: the answer is then refused.
	body, err = io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err != nil {
		return "", nil
	}
	return strconv.Itoa(response.StatusCode), body
}
