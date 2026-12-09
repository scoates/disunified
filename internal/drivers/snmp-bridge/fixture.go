package snmpbridge

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// FixtureRunner serves recorded `snmpbulkwalk -v2c -On` output instead of a
// switch. The fixtures under docs/fixtures/snmp-bridge/swos-2.18 and
// docs/fixtures/snmp-bridge/binardat are real walks, scrubbed by
// scripts/sanitize-snmp-bridge.py.
type FixtureRunner struct {
	Values map[string]Value
	Walks  []string // roots asked for, in order
}

var (
	walkLine = regexp.MustCompile(`^\.?([0-9.]+) = ([A-Za-z0-9-]+): ?(.*)$`)
	// An empty OCTET STRING is printed with no type: `.1.3... = ""`.
	emptyLine = regexp.MustCompile(`^\.?([0-9.]+) = ""$`)
	hexLine   = regexp.MustCompile(`^[0-9A-Fa-f]{2}( [0-9A-Fa-f]{2})* ?$`)
)

// NewFixtureRunner loads every walk-*.txt in dir.
func NewFixtureRunner(dir string) (*FixtureRunner, error) {
	files, err := filepath.Glob(filepath.Join(dir, "walk-*.txt"))
	if err != nil {
		return nil, err
	}
	f := &FixtureRunner{Values: map[string]Value{}}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		if err := f.load(string(b)); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if len(f.Values) == 0 {
		return nil, fmt.Errorf("snmp-bridge: no walk-*.txt lines in %s", dir)
	}
	return f, nil
}

// load parses snmpwalk text. A Hex-STRING longer than one line continues
// on lines that do not start with an OID.
func (f *FixtureRunner) load(text string) error {
	var lastOID, lastType string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if e := emptyLine.FindStringSubmatch(line); e != nil {
			f.Values[e[1]] = Value{Octet: true}
			lastType = ""
			continue
		}
		m := walkLine.FindStringSubmatch(line)
		if m == nil {
			if lastType == "Hex-STRING" && hexLine.MatchString(strings.TrimSpace(line)) {
				b, err := parseHex(line)
				if err != nil {
					return err
				}
				v := f.Values[lastOID]
				v.Bytes = append(v.Bytes, b...)
				f.Values[lastOID] = v
			}
			continue
		}
		lastOID, lastType = m[1], m[2]
		v, err := fixtureValue(m[2], m[3])
		if err != nil {
			return fmt.Errorf("%s: %w", m[1], err)
		}
		f.Values[m[1]] = v
	}
	return nil
}

// fixtureValue turns snmpwalk's rendering into what pduValue produces for
// the same object.
func fixtureValue(typ, raw string) (Value, error) {
	v := strings.TrimSpace(raw)
	switch typ {
	case "STRING":
		if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
			v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
		}
		return Value{Bytes: []byte(v), Octet: true}, nil
	case "Hex-STRING":
		b, err := parseHex(v)
		return Value{Bytes: b, Octet: true}, err
	case "Timeticks":
		if i := strings.Index(v, ")"); strings.HasPrefix(v, "(") && i > 1 {
			v = v[1:i]
		}
	case "OID":
		v = strings.TrimPrefix(v, ".")
	case "INTEGER":
		// "up(1)" -> "1"
		if i := strings.LastIndex(v, "("); i >= 0 && strings.HasSuffix(v, ")") {
			v = v[i+1 : len(v)-1]
		}
	}
	return Value{Text: v}, nil
}

func parseHex(s string) ([]byte, error) {
	return hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
}

func (f *FixtureRunner) Walk(_ context.Context, root string) (map[string]Value, error) {
	root = strings.TrimPrefix(root, ".")
	f.Walks = append(f.Walks, root)
	out := map[string]Value{}
	for oid, v := range f.Values {
		if oid == root || strings.HasPrefix(oid, root+".") {
			out[oid] = v
		}
	}
	return out, nil
}
