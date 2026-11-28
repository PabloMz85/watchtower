package auth_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func writeFixtureJSON(w http.ResponseWriter, body any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(body)
}

// Invalid JSON and body-limit fixtures must retain their exact wire bytes.
func writeFixtureRaw(w http.ResponseWriter, status int, contentType, body string) error {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	n, err := io.WriteString(w, body)
	if err == nil && n != len(body) {
		return io.ErrShortWrite
	}
	return err
}

func TestWriteFixtureJSONContract(t *testing.T) {
	token := "<script>\"&\r\n"
	response := httptest.NewRecorder()
	body := map[string]any{
		"token":      token,
		"expires_in": json.RawMessage(`9223372036854775808`),
		"issued_at":  json.RawMessage(`null`),
	}
	if err := writeFixtureJSON(response, body); err != nil {
		t.Fatal(err)
	}
	result := response.Result()
	defer result.Body.Close()
	if result.StatusCode != http.StatusOK || result.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("JSON response context = %d, %q", result.StatusCode, result.Header.Get("Content-Type"))
	}
	if strings.Contains(response.Body.String(), "<script>") {
		t.Fatal("JSON encoder did not escape HTML characters")
	}
	var got struct {
		Token     string          `json:"token"`
		ExpiresIn json.RawMessage `json:"expires_in"`
		IssuedAt  json.RawMessage `json:"issued_at"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Token != token || string(got.ExpiresIn) != "9223372036854775808" || string(got.IssuedAt) != "null" {
		t.Fatal("JSON fixture changed token or raw lifetime field types")
	}
}

func TestWriteFixtureRawContract(t *testing.T) {
	for _, test := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"malformed JSON", "application/json", `{"token":`, http.StatusOK},
		{"trailing JSON", "application/json", `{"token":"fixture"} trailing`, http.StatusOK},
		{"oversize", "text/plain; charset=utf-8", strings.Repeat("x", (1<<20)+1), http.StatusOK},
		{"status", "text/plain; charset=utf-8", "<private>\r\n&", http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			if err := writeFixtureRaw(response, test.status, test.contentType, test.body); err != nil {
				t.Fatal(err)
			}
			result := response.Result()
			defer result.Body.Close()
			if result.StatusCode != test.status || result.Header.Get("Content-Type") != test.contentType {
				t.Fatalf("raw response context = %d, %q", result.StatusCode, result.Header.Get("Content-Type"))
			}
			if response.Body.String() != test.body {
				t.Fatal("raw fixture bytes changed")
			}
		})
	}
}

type fixtureErrorWriter struct {
	header http.Header
	err    error
}

func (w *fixtureErrorWriter) Header() http.Header       { return w.header }
func (w *fixtureErrorWriter) WriteHeader(int)           {}
func (w *fixtureErrorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteFixtureResponseErrors(t *testing.T) {
	want := errors.New("fixture write failed")
	for _, test := range []struct {
		name  string
		write func(http.ResponseWriter) error
	}{
		{"JSON", func(w http.ResponseWriter) error { return writeFixtureJSON(w, map[string]string{"token": "fixture"}) }},
		{"raw", func(w http.ResponseWriter) error { return writeFixtureRaw(w, http.StatusOK, "application/json", `{`) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := &fixtureErrorWriter{header: make(http.Header), err: want}
			if err := test.write(w); !errors.Is(err, want) {
				t.Fatalf("write error = %v; want %v", err, want)
			}
		})
	}
	w := &fixtureErrorWriter{header: make(http.Header)}
	if err := writeFixtureRaw(w, http.StatusOK, "application/json", `{`); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v", err)
	}
	if err := writeFixtureJSON(httptest.NewRecorder(), make(chan int)); err == nil {
		t.Fatal("JSON encoding error ignored")
	}
}
