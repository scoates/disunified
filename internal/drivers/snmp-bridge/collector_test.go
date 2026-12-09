package snmpbridge

import (
	"context"
	"strings"
	"testing"

	"github.com/TechBlueprints/disunified/internal/devicemodel"
)

const (
	swosFixture     = "../../../docs/fixtures/snmp-bridge/swos-2.18"
	binardatFixture = "../../../docs/fixtures/snmp-bridge/binardat"
)

// swosOptions number a CRS305's ports as its front panel does: SFP1-4 as
// ports 1-4, MGMT (bridge port 1) as port 5.
var swosOptions = map[string]string{
	"port_map": "1:5,2:1,3:2,4:3,5:4",
	"media":    "1-4:SFP+,5:1G-T",
	"uplink":   "1",
}

var binardatOptions = map[string]string{
	"media":  "1-4:10G-T,5-8:SFP+",
	"uplink": "8",
}

func collect(t *testing.T, dir string, opts map[string]string) (*devicemodel.Snapshot, *FixtureRunner) {
	t.Helper()
	r, err := NewFixtureRunner(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCollector(r, opts)
	if err != nil {
		t.Fatal(err)
	}
	c.SetOptions("192.0.2.10", map[string]string{"netmask": "255.255.255.0", "gateway": "192.0.2.1"})
	snap, err := c.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap, r
}

func TestSwOSIdentityAndPorts(t *testing.T) {
	snap, r := collect(t, swosFixture, swosOptions)
	sys := snap.System
	if sys.Vendor != "MikroTik" || sys.Model != "CRS305-1G-4S+" || sys.Version != "2.18" {
		t.Errorf("identity %q %q %q", sys.Vendor, sys.Model, sys.Version)
	}
	if !strings.HasPrefix(sys.MAC, "02:00:00:00:") {
		t.Errorf("MAC %q: want the scrubbed bridge address", sys.MAC)
	}
	if len(snap.Ports) != 5 {
		t.Fatalf("%d ports, want 5", len(snap.Ports))
	}
	for i, want := range []struct {
		media devicemodel.Media
		speed int
		stp   string
	}{
		{devicemodel.MediaSFPPlus, 10000, "forwarding"},
		{devicemodel.MediaSFPPlus, 10000, "forwarding"},
		{devicemodel.MediaSFPPlus, 10000, "forwarding"},
		{devicemodel.MediaSFPPlus, 10000, "forwarding"},
		{devicemodel.MediaCopper1G, 1000, "blocking"}, // MGMT, held by RSTP
	} {
		p := snap.Ports[i]
		if p.Index != i+1 || p.Media != want.media || !p.Up || p.SpeedMbps != want.speed || p.STPState != want.stp {
			t.Errorf("port %d: index %d media %q up %v speed %d stp %q", i+1, p.Index, p.Media, p.Up, p.SpeedMbps, p.STPState)
		}
		if p.Counters.RxBytes == 0 {
			t.Errorf("port %d: no receive counter", p.Index)
		}
	}
	if snap.UplinkPort() != 1 {
		t.Errorf("uplink %d, want 1", snap.UplinkPort())
	}
	if sys.STPMode != "rstp" || sys.STPRoot == "" || sys.STPRoot == sys.MAC {
		t.Errorf("stp mode %q root %q (own %q)", sys.STPMode, sys.STPRoot, sys.MAC)
	}
	// No Q-BRIDGE on SwOS: no VLAN list, port modes unknown, every entry
	// on the untagged network.
	if len(snap.VLANs) != 0 || snap.Ports[0].VLAN.Mode != "" {
		t.Errorf("VLANs %v, port 1 mode %q", snap.VLANs, snap.Ports[0].VLAN.Mode)
	}
	if len(snap.MACTable) == 0 {
		t.Fatal("empty MAC table")
	}
	for _, e := range snap.MACTable {
		if e.VLAN != 1 || e.MAC == sys.MAC || e.PortIndex < 1 || e.PortIndex > 5 {
			t.Errorf("entry %+v", e)
		}
	}
	if len(snap.Ports[4].MACs) != 0 {
		t.Errorf("MGMT (blocking) learned %d addresses", len(snap.Ports[4].MACs))
	}
	for _, root := range r.Walks {
		if strings.HasPrefix(root, "1.3.6.1.4.1.") {
			t.Errorf("walked vendor subtree %s", root)
		}
	}
}

func TestBinardatIdentityPortsAndVLANs(t *testing.T) {
	snap, _ := collect(t, binardatFixture, binardatOptions)
	sys := snap.System
	if len(snap.Ports) != 8 {
		t.Fatalf("%d ports, want 8", len(snap.Ports))
	}
	// Its address lives on Vlan1, whose MAC is not the bridge address.
	r, _ := NewFixtureRunner(binardatFixture)
	bridge := macString(r.Values["1.3.6.1.2.1.17.1.1.0"].Bytes)
	if sys.MAC == "" || sys.MAC == bridge {
		t.Errorf("MAC %q: want Vlan1's, not the bridge address %q", sys.MAC, bridge)
	}
	if sys.STPPriority != 61440 {
		t.Errorf("priority %d", sys.STPPriority)
	}
	// MSTP reports itself as the root of its region; the root port hears
	// the real one, the same root the CRS305 reports.
	swos, _ := collect(t, swosFixture, swosOptions)
	if sys.STPRoot != swos.System.STPRoot {
		t.Errorf("root %q, want the CRS305's %q", sys.STPRoot, swos.System.STPRoot)
	}
	p := func(i int) devicemodel.Port { return snap.Ports[i-1] }
	if p(8).STPState != "forwarding" || p(8).STPPathCost != 2000 || p(8).SpeedMbps != 10000 {
		t.Errorf("port 8 %q cost %d speed %d", p(8).STPState, p(8).STPPathCost, p(8).SpeedMbps)
	}
	if p(3).STPState != "blocking" || !p(3).Up {
		t.Errorf("port 3 (alternate) %q up %v", p(3).STPState, p(3).Up)
	}
	for _, i := range []int{3, 4, 8} {
		if v := p(i).VLAN; v.Mode != "trunk" || v.NativeVLAN != 1 || !v.AllowAll {
			t.Errorf("port %d VLAN %+v, want trunk native 1 all", i, v)
		}
	}
	if v := p(1).VLAN; v.Mode != "access" || v.NativeVLAN != 5 {
		t.Errorf("port 1 VLAN %+v, want access 5", v)
	}
	if len(snap.VLANs) != 2048 {
		t.Errorf("%d VLANs", len(snap.VLANs))
	}
	tagged := false
	for _, e := range snap.MACTable {
		if e.VLAN != 1 {
			tagged = true
		}
		if e.PortIndex == 3 {
			t.Errorf("blocking port 3 learned %s", e.MAC)
		}
	}
	if !tagged {
		t.Error("no MAC entry on a tagged VLAN: Q-BRIDGE FDB not read")
	}
}

// The controller places a device on the port where an upstream switch
// reports its MAC: the CRS305 reports the Binardat's management MAC on
// its port 4.
func TestCRS305SeesBinardatOnPort4(t *testing.T) {
	swos, _ := collect(t, swosFixture, swosOptions)
	bin, _ := collect(t, binardatFixture, binardatOptions)
	for _, e := range swos.Ports[3].MACs {
		if e.MAC == bin.System.MAC {
			return
		}
	}
	t.Errorf("CRS305 port 4 does not list the Binardat's %s", bin.System.MAC)
}

// A generic agent (sysDescr "Switch", no known enterprise) takes its
// identity from the options, which is what names it in UniFi.
func TestIdentityOptionsOverrideAGenericAgent(t *testing.T) {
	opts := map[string]string{"vendor": "Acme", "model": "XG-8"}
	for k, v := range binardatOptions {
		opts[k] = v
	}
	snap, _ := collect(t, binardatFixture, opts)
	if snap.System.Vendor != "Acme" || snap.System.Model != "XG-8" {
		t.Errorf("identity %q %q", snap.System.Vendor, snap.System.Model)
	}
	plain, _ := collect(t, binardatFixture, binardatOptions)
	if plain.System.Vendor != "" || plain.System.Model != "Switch" {
		t.Errorf("without options: %q %q", plain.System.Vendor, plain.System.Model)
	}
}

func TestStartRefusesUplinkOutsidePorts(t *testing.T) {
	r, _ := NewFixtureRunner(swosFixture)
	c, err := NewCollector(r, map[string]string{"uplink": "9"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(context.Background()); err == nil {
		t.Error("uplink 9 on a 5-port switch: want an error")
	}
}

func TestOptionParsing(t *testing.T) {
	if _, err := ParsePortMap("1:2,2:2"); err == nil {
		t.Error("port_map with a repeated index: want an error")
	}
	if _, err := ParsePortMap("1-2"); err == nil {
		t.Error("port_map without a colon: want an error")
	}
	m, err := ParseMedia("1-4:SFP+,5:1G-T")
	if err != nil || len(m) != 5 || m[4] != devicemodel.MediaSFPPlus || m[5] != devicemodel.MediaCopper1G {
		t.Errorf("media %v %v", m, err)
	}
	if _, err := ParseMedia("1:fibre"); err == nil {
		t.Error("unknown media: want an error")
	}
}
