// Package snmpbridge presents a switch that can only be read over SNMP as
// an adopted UniFi switch, read-only.
//
// It reads standard MIBs only: SNMPv2-MIB (identity, uptime), IF-MIB
// (ports, link, speed, counters), BRIDGE-MIB (bridge ports, MAC table,
// spanning tree) and, where the agent has them, Q-BRIDGE-MIB (VLAN of each
// learned address, VLAN membership). Vendor subtrees are never walked.
//
// Written against two switches, with fixtures in docs/fixtures/snmp-bridge:
//
//   - MikroTik CRS305-1G-4S+ on SwOS 2.18 (swos-2.18): v1/v2c reads only, no
//     Q-BRIDGE, no LLDP.
//   - A Binardat 8-port 10G switch (binardat): Q-BRIDGE and LLDP-MIB; its
//     STP port table appears only while spanning tree is on.
//
// Nothing is ever written to the device: the driver implements no
// Controller, so the loop applies nothing.
package snmpbridge

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/TechBlueprints/disunified/internal/devicemodel"
)

// Driver is the read-only SNMP switch driver.
//
// Config: url = the switch's address (host or host:port; a scheme prefix
// is accepted and ignored). Options:
//
//	community  SNMPv2c read community (default "public")
//	port_map   bridge port -> front-panel index, "1:5,2:1,3:2,4:3,5:4"
//	           (default: bridge port number = index)
//	media      front-panel index -> media, "1-4:SFP+,5:1G-T"; values from
//	           devicemodel.Media (1G-T, 2.5G-T, 10G-T, SFP, SFP+, SFP28...)
//	uplink     front-panel index of the uplink port. SNMP gives no LLDP
//	           neighbour on SwOS, so without this the driver has no uplink.
//	vendor, model
//	           identity to report when the agent's own is generic (a
//	           sysDescr of "Switch"); they name the device in UniFi
//	timeout    per-request timeout, a Go duration (default 5s)
//	mac, netmask, gateway, gateway_mac
//	           reachability overrides (internal/drivers/reach)
type Driver struct{}

func init() { devicemodel.RegisterDriver(Driver{}) }

func (Driver) Name() string { return "snmp-bridge" }

func (Driver) Describe() string {
	return "switch read over SNMPv2c standard MIBs (IF-MIB, BRIDGE-MIB, Q-BRIDGE-MIB); read-only; verified on MikroTik SwOS 2.18 and a Binardat 8-port 10G"
}

// Open parses the options and builds the collector. Start reads the switch
// once, so a wrong community or an unreachable switch fails there.
func (Driver) Open(ctx context.Context, cfg devicemodel.DriverConfig) (devicemodel.Device, error) {
	host := stripScheme(strings.TrimSpace(cfg.URL))
	if host == "" {
		return nil, errors.New("snmp-bridge: set url: the switch's address")
	}
	r := NewSNMP(host)
	if v := cfg.Options["community"]; v != "" {
		r.Community = v
	}
	if v := cfg.Options["timeout"]; v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("snmp-bridge: timeout %q: %w", v, err)
		}
		r.Timeout = d
	}
	c, err := NewCollector(r, cfg.Options)
	if err != nil {
		return nil, err
	}
	c.Driver = "snmp-bridge"
	c.SetOptions(r.Host, cfg.Options)
	return c, nil
}

// ParsePortMap reads "bridgeport:index,..." into a map.
func ParsePortMap(s string) (map[int]int, error) {
	out := map[int]int{}
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		bp, idx, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			return nil, fmt.Errorf("port_map entry %q: want bridgeport:index", part)
		}
		b, err1 := strconv.Atoi(strings.TrimSpace(bp))
		i, err2 := strconv.Atoi(strings.TrimSpace(idx))
		if err1 != nil || err2 != nil || b < 1 || i < 1 {
			return nil, fmt.Errorf("port_map entry %q: want two numbers >= 1", part)
		}
		if seen[i] {
			return nil, fmt.Errorf("port_map: index %d used twice", i)
		}
		seen[i] = true
		out[b] = i
	}
	return out, nil
}

// ParseMedia reads "1-4:SFP+,5:1G-T" into index -> media.
func ParseMedia(s string) (map[int]devicemodel.Media, error) {
	out := map[int]devicemodel.Media{}
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	known := map[devicemodel.Media]bool{
		devicemodel.MediaCopper1G: true, devicemodel.MediaCopper2G5: true, devicemodel.MediaCopper10G: true,
		devicemodel.MediaSFP: true, devicemodel.MediaSFPPlus: true, devicemodel.MediaSFP28: true,
		devicemodel.MediaQSFPPlus: true, devicemodel.MediaQSFP28: true,
	}
	for _, part := range strings.Split(s, ",") {
		rng, m, ok := strings.Cut(strings.TrimSpace(part), ":")
		media := devicemodel.Media(strings.TrimSpace(m))
		if !ok || !known[media] {
			return nil, fmt.Errorf("media entry %q: want index[-index]:media", part)
		}
		lo, hi, isRange := strings.Cut(rng, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 1 || b < a {
			return nil, fmt.Errorf("media entry %q: bad index range", part)
		}
		for i := a; i <= b; i++ {
			out[i] = media
		}
	}
	return out, nil
}

// stripScheme accepts the address with or without a scheme or path, and
// keeps an explicit port.
func stripScheme(s string) string {
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if h, _, ok := strings.Cut(s, "/"); ok {
		s = h
	}
	return s
}

var (
	_ devicemodel.Driver          = Driver{}
	_ devicemodel.Device          = (*Collector)(nil)
	_ devicemodel.SiteNetworkUser = (*Collector)(nil)
)
