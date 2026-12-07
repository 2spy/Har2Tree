package har

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const defaultMaxBodyKeep = 2 * 1024 * 1024 // 2 MiB max text retained per kept entry

// StreamEntries streams log.entries one by one from a potentially huge HAR file
// without loading the whole file into memory.
func StreamEntries(path string, fn func(index int, entry Entry) error) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open har: %w", err)
	}
	defer f.Close()

	return StreamEntriesFromReader(bufio.NewReaderSize(f, 1<<20), fn)
}

// StreamEntriesFromReader parses log.entries from any io.Reader in streaming fashion.
func StreamEntriesFromReader(r io.Reader, fn func(index int, entry Entry) error) error {
	dec := json.NewDecoder(r)

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("read root token: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("invalid har: expected root object, got %v", tok)
	}

	foundLog := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("read root key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("expected string key, got %v", keyTok)
		}
		if key != "log" {
			if err := skipValue(dec); err != nil {
				return fmt.Errorf("skip root key %q: %w", key, err)
			}
			continue
		}
		foundLog = true
		if err := streamLogObject(dec, fn); err != nil {
			return err
		}
	}
	if !foundLog {
		return fmt.Errorf("invalid har: missing top-level \"log\" object")
	}
	return nil
}

func streamLogObject(dec *json.Decoder, fn func(index int, entry Entry) error) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("read log start: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("invalid har: expected \"log\" object, got %v", tok)
	}

	foundEntries := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("read log key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("expected string key in log, got %v", keyTok)
		}
		if key != "entries" {
			if err := skipValue(dec); err != nil {
				return fmt.Errorf("skip log key %q: %w", key, err)
			}
			continue
		}
		foundEntries = true
		arrTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("read entries start: %w", err)
		}
		if d, ok := arrTok.(json.Delim); !ok || d != '[' {
			return fmt.Errorf("invalid har: expected \"entries\" array, got %v", arrTok)
		}

		idx := 0
		for dec.More() {
			var e Entry
			if err := dec.Decode(&e); err != nil {
				return fmt.Errorf("decode entry %d: %w", idx, err)
			}
			if err := fn(idx, e); err != nil {
				return err
			}
			idx++
		}
		// consume closing ']'
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("read entries end: %w", err)
		}
	}
	// consume closing '}'
	if _, err := dec.Token(); err != nil && err != io.EOF {
		return fmt.Errorf("read log end: %w", err)
	}
	if !foundEntries {
		return fmt.Errorf("invalid har: missing \"log.entries\" array")
	}
	return nil
}

func skipValue(dec *json.Decoder) error {
	var raw json.RawMessage
	return dec.Decode(&raw)
}

// DecodeContentText decodes base64 text when appropriate and caps huge payloads.
func DecodeContentText(c Content) string {
	txt := c.Text
	if txt == "" {
		return ""
	}
	if strings.EqualFold(c.Encoding, "base64") {
		if !IsTextLikeMime(c.MimeType) {
			return ""
		}
		if len(txt) > defaultMaxBodyKeep*2 {
			return ""
		}
		decoded, err := base64.StdEncoding.DecodeString(txt)
		if err != nil {
			return ""
		}
		txt = string(decoded)
	}
	if len(txt) > defaultMaxBodyKeep {
		txt = txt[:defaultMaxBodyKeep]
	}
	return txt
}

func IsTextLikeMime(mime string) bool {
	m := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	if m == "" {
		return true
	}
	if strings.HasPrefix(m, "text/") {
		return true
	}
	switch {
	case strings.Contains(m, "json"),
		strings.Contains(m, "xml"),
		strings.Contains(m, "x-www-form-urlencoded"),
		strings.Contains(m, "graphql"),
		strings.Contains(m, "html"):
		return true
	}
	return false
}
