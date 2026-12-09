package snmpbridge

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Value is one object as read: Bytes for an OCTET STRING (raw, so a MAC, a
// port bitmap and a name are all read the same way), Text for everything
// else (numbers as decimal, Timeticks as the raw tick count, OIDs without
// the leading dot).
type Value struct {
	Bytes []byte
	Text  string
	Octet bool
}

// String is the value as text: an OCTET STRING's bytes, or Text.
func (v Value) String() string {
	if v.Octet {
		return string(v.Bytes)
	}
	return v.Text
}

// Int is the value as a number, 0 if it is not one.
func (v Value) Int() int64 {
	n, _ := strconv.ParseInt(v.Text, 10, 64)
	return n
}

// Uint is the value as an unsigned number, 0 if it is not one.
func (v Value) Uint() uint64 {
	n, _ := strconv.ParseUint(v.Text, 10, 64)
	return n
}

// Runner is the driver's one transport seam, so a test can serve a
// recorded walk (fixture.go).
type Runner interface {
	// Walk returns every object under root, numeric OID without the
	// leading dot -> value. An empty subtree is an empty map, not an error.
	Walk(ctx context.Context, root string) (map[string]Value, error)
}

// SNMP is the live Runner: SNMPv2c GetBulk walks.
type SNMP struct {
	Host      string // host or host:port
	Community string
	Timeout   time.Duration
	Retries   int
}

// NewSNMP builds a live runner with the defaults.
func NewSNMP(host string) *SNMP {
	return &SNMP{Host: host, Community: "public", Timeout: 5 * time.Second, Retries: 2}
}

func (s *SNMP) Walk(ctx context.Context, root string) (map[string]Value, error) {
	host, port := s.Host, uint16(161)
	if h, p, ok := strings.Cut(s.Host, ":"); ok {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("snmp-bridge: port in %q: %w", s.Host, err)
		}
		host, port = h, uint16(n)
	}
	g := &gosnmp.GoSNMP{
		Target:         host,
		Port:           port,
		Community:      s.Community,
		Version:        gosnmp.Version2c,
		Timeout:        s.Timeout,
		Retries:        s.Retries,
		MaxRepetitions: 25,
		Context:        ctx,
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s: %w", s.Host, err)
	}
	defer g.Conn.Close()
	pdus, err := g.BulkWalkAll(root)
	if err != nil {
		return nil, fmt.Errorf("snmp walk %s on %s: %w", root, s.Host, err)
	}
	out := make(map[string]Value, len(pdus))
	for _, p := range pdus {
		switch p.Type {
		case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
			continue
		}
		out[strings.TrimPrefix(p.Name, ".")] = pduValue(p)
	}
	return out, nil
}

func pduValue(p gosnmp.SnmpPDU) Value {
	switch p.Type {
	case gosnmp.OctetString:
		b, _ := p.Value.([]byte)
		return Value{Bytes: b, Octet: true}
	case gosnmp.ObjectIdentifier:
		s, _ := p.Value.(string)
		return Value{Text: strings.TrimPrefix(s, ".")}
	}
	switch v := p.Value.(type) {
	case int:
		return Value{Text: strconv.Itoa(v)}
	case int64:
		return Value{Text: strconv.FormatInt(v, 10)}
	case uint:
		return Value{Text: strconv.FormatUint(uint64(v), 10)}
	case uint32:
		return Value{Text: strconv.FormatUint(uint64(v), 10)}
	case uint64:
		return Value{Text: strconv.FormatUint(v, 10)}
	case string:
		return Value{Text: v}
	case []byte:
		return Value{Bytes: v, Octet: true}
	}
	return Value{Text: fmt.Sprint(p.Value)}
}
