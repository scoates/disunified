package snmpbridge

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TechBlueprints/disunified/internal/devicemodel"
	"github.com/TechBlueprints/disunified/internal/drivers/reach"
)

// The subtrees the driver walks. Every one is a standard MIB.
const (
	oidSystem   = "1.3.6.1.2.1.1"            // SNMPv2-MIB system
	oidIfTable  = "1.3.6.1.2.1.2.2.1"        // IF-MIB ifTable
	oidIfXTable = "1.3.6.1.2.1.31.1.1.1"     // IF-MIB ifXTable
	oidBase     = "1.3.6.1.2.1.17.1"         // BRIDGE-MIB dot1dBase
	oidStp      = "1.3.6.1.2.1.17.2"         // BRIDGE-MIB dot1dStp
	oidFdb      = "1.3.6.1.2.1.17.4.3.1"     // BRIDGE-MIB dot1dTpFdbTable
	oidQFdb     = "1.3.6.1.2.1.17.7.1.2.2.1" // Q-BRIDGE-MIB dot1qTpFdbTable
	oidQStatic  = "1.3.6.1.2.1.17.7.1.4.3.1" // Q-BRIDGE-MIB dot1qVlanStaticTable
	oidQEgress  = oidQStatic + ".2"          // dot1qVlanStaticEgressPorts
	oidQUntag   = oidQStatic + ".4"          // dot1qVlanStaticUntaggedPorts
	oidQPvid    = "1.3.6.1.2.1.17.7.1.4.5.1.1"
	oidLldpRem  = "1.0.8802.1.1.2.1.4.1.1" // LLDP-MIB lldpRemTable
)

// The VLAN table is walked by the two columns read: an agent with every
// VLAN defined has thousands of rows per column.
var walkRoots = []string{oidSystem, oidIfTable, oidIfXTable, oidBase, oidStp, oidFdb, oidQFdb, oidQEgress, oidQUntag, oidQPvid, oidLldpRem}

// Collector reads one switch.
type Collector struct {
	reach.Identity

	r       Runner
	portMap map[int]int // bridge port -> front-panel index
	media   map[int]devicemodel.Media
	uplink  int
	vendor  string // operator's override, "" = the agent's
	model   string
}

// NewCollector builds a collector from the driver options.
func NewCollector(r Runner, opts map[string]string) (*Collector, error) {
	c := &Collector{r: r, vendor: strings.TrimSpace(opts["vendor"]), model: strings.TrimSpace(opts["model"])}
	var err error
	if c.portMap, err = ParsePortMap(opts["port_map"]); err != nil {
		return nil, fmt.Errorf("snmp-bridge: %w", err)
	}
	if c.media, err = ParseMedia(opts["media"]); err != nil {
		return nil, fmt.Errorf("snmp-bridge: %w", err)
	}
	if v := strings.TrimSpace(opts["uplink"]); v != "" {
		if c.uplink, err = strconv.Atoi(v); err != nil || c.uplink < 1 {
			return nil, fmt.Errorf("snmp-bridge: uplink %q: want a port index >= 1", v)
		}
	}
	return c, nil
}

// SetSiteNetworkLookup takes the site's network list for the netmask and
// gateway the switch cannot report over these MIBs.
func (c *Collector) SetSiteNetworkLookup(lookup func(ctx context.Context, ip string) (devicemodel.SiteNetwork, error)) {
	c.Identity.SiteNetwork = lookup
}

// Start reads the switch once and checks that it is one: a bridge with
// ports, a bridge address and a name.
func (c *Collector) Start(ctx context.Context) (*devicemodel.Snapshot, error) {
	snap, err := c.Collect(ctx)
	if err != nil {
		return nil, err
	}
	if len(snap.Ports) == 0 {
		return nil, fmt.Errorf("snmp-bridge: %s answered but reported no bridge ports (dot1dBasePortTable is empty)", c.Addr)
	}
	if snap.System.MAC == "" {
		return nil, fmt.Errorf("snmp-bridge: %s reported no bridge address (dot1dBaseBridgeAddress)", c.Addr)
	}
	if c.uplink > 0 && portByIndex(snap.Ports, c.uplink) == nil {
		return nil, fmt.Errorf("snmp-bridge: uplink %d is not one of the %d ports", c.uplink, len(snap.Ports))
	}
	log.Printf("snmp-bridge: %s %q at %s, %d ports, %d MAC entries, STP %s (read-only)",
		snap.System.MAC, snap.System.Hostname, c.Addr, len(snap.Ports), len(snap.MACTable), orNone(snap.System.STPMode))
	return snap, nil
}

func (c *Collector) Close() error { return nil }

// Collect walks every subtree and builds the snapshot.
func (c *Collector) Collect(ctx context.Context) (*devicemodel.Snapshot, error) {
	w := map[string]map[string]Value{}
	for _, root := range walkRoots {
		m, err := c.r.Walk(ctx, root)
		if err != nil {
			return nil, err
		}
		w[root] = m
	}
	if len(w[oidSystem]) == 0 {
		return nil, fmt.Errorf("snmp-bridge: %s returned no system group; wrong community?", c.Addr)
	}
	snap := &devicemodel.Snapshot{TakenAt: time.Now()}
	snap.System = system(w[oidSystem], w[oidBase], w[oidIfTable])
	if c.vendor != "" {
		snap.System.Vendor = c.vendor
	}
	if c.model != "" {
		snap.System.Model = c.model
	}
	bp2if := column(w[oidBase], "1.3.6.1.2.1.17.1.4.1.2") // dot1dBasePortIfIndex
	if2bp := map[int]int{}
	for bp, v := range bp2if {
		if2bp[int(v.Int())] = bp
	}
	index := func(bp int) int {
		if i, ok := c.portMap[bp]; ok {
			return i
		}
		return bp
	}

	snap.Ports = c.ports(w, bp2if, index)
	stpSystem(&snap.System, w[oidStp])
	snap.MACTable = macTable(w[oidFdb], w[oidQFdb], index, snap.System.MAC)
	for _, e := range snap.MACTable {
		if p := portByIndex(snap.Ports, e.PortIndex); p != nil {
			p.MACs = append(p.MACs, e)
		}
	}
	snap.System.MACTableUsed = len(snap.MACTable)
	snap.VLANs = vlans(w[oidQEgress])
	if c.uplink > 0 {
		snap.UplinkHint, snap.UplinkFixed = c.uplink, true
	}
	c.Fill(ctx, &snap.System)
	return snap, nil
}

// system reads identity. The MAC is the one the LAN sees the switch's
// address on: a routed VLAN interface's (ifType l3ipvlan) when the agent
// lists one, since its management address lives there and its bridge
// address can differ, else the bridge address.
func system(sys, base, it map[string]Value) devicemodel.System {
	s := devicemodel.System{
		Model:    sys["1.3.6.1.2.1.1.1.0"].String(),
		Hostname: sys["1.3.6.1.2.1.1.5.0"].String(),
		Uptime:   time.Duration(sys["1.3.6.1.2.1.1.3.0"].Int()) * 10 * time.Millisecond,
		MAC:      macString(base["1.3.6.1.2.1.17.1.1.0"].Bytes),
	}
	var vlanIfs []int
	for ifi, typ := range column(it, oidIfTable+".3") {
		if typ.Int() == 136 { // l3ipvlan
			vlanIfs = append(vlanIfs, ifi)
		}
	}
	sort.Ints(vlanIfs)
	for _, ifi := range vlanIfs {
		if m := physMAC(it[fmt.Sprintf("%s.6.%d", oidIfTable, ifi)]); m != "" {
			s.MAC = m
			break
		}
	}
	// sysObjectID's enterprise number names the vendor; only the ones seen
	// are named.
	switch enterprise(sys["1.3.6.1.2.1.1.2.0"].Text) {
	case "14988":
		s.Vendor = "MikroTik"
	}
	// SwOS puts its version in sysDescr: "CRS305-1G-4S+ SwOS v2.18".
	if model, ver, ok := strings.Cut(s.Model, " SwOS v"); ok {
		s.Model, s.Version = model, ver
	}
	return s
}

func (c *Collector) ports(w map[string]map[string]Value, bp2if map[int]Value, index func(int) int) []devicemodel.Port {
	it, xt, stp := w[oidIfTable], w[oidIfXTable], w[oidStp]
	stpState := column(stp, "1.3.6.1.2.1.17.2.15.1.3")
	stpCost := column(stp, "1.3.6.1.2.1.17.2.15.1.5")
	pvid := column(w[oidQPvid], oidQPvid)
	egress, untagged := column(w[oidQEgress], oidQEgress), column(w[oidQUntag], oidQUntag)
	neighbours := lldpNeighbours(w[oidLldpRem])

	var out []devicemodel.Port
	for bp, ifv := range bp2if {
		ifi := strconv.FormatInt(ifv.Int(), 10)
		get := func(table map[string]Value, col string) Value { return table[col+"."+ifi] }
		p := devicemodel.Port{
			Index:   index(bp),
			IfName:  get(xt, oidIfXTable+".1").String(),
			Media:   c.media[index(bp)],
			Lanes:   1,
			Present: true,
			Enabled: get(it, oidIfTable+".7").Int() == 1,
			Up:      get(it, oidIfTable+".8").Int() == 1,
			MTU:     int(get(it, oidIfTable+".4").Int()),
		}
		if p.IfName == "" {
			p.IfName = get(it, oidIfTable+".2").String()
		}
		p.Interfaces = []string{p.IfName}
		p.Description = get(xt, oidIfXTable+".18").String()
		p.Name = p.Description
		if p.Name == "" {
			p.Name = p.IfName
		}
		if p.Up {
			p.SpeedMbps = int(get(xt, oidIfXTable+".15").Int())
			if p.SpeedMbps == 0 {
				p.SpeedMbps = int(get(it, oidIfTable+".5").Uint() / 1_000_000)
			}
			// No duplex in these MIBs; every port here is 1G or faster,
			// where half duplex does not exist.
			p.FullDuplex = true
		}
		p.Counters = counters(it, xt, ifi)
		if s, ok := stpState[bp]; ok {
			p.STPState = stpStateName(s.Int())
			p.STPPathCost = int(stpCost[bp].Int())
		}
		p.VLAN = portVLAN(bp, pvid, egress, untagged)
		if n := neighbours[bp]; n != nil {
			p.Neighbor = n
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

func counters(it, xt map[string]Value, ifi string) devicemodel.Counters {
	g := func(table map[string]Value, col string) uint64 { return table[col+"."+ifi].Uint() }
	hc := func(col int, fallback string) uint64 {
		if v, ok := xt[fmt.Sprintf("%s.%d.%s", oidIfXTable, col, ifi)]; ok {
			return v.Uint()
		}
		if fallback == "" {
			return 0
		}
		return g(it, fallback)
	}
	c := devicemodel.Counters{
		RxBytes:     hc(6, oidIfTable+".10"),
		TxBytes:     hc(10, oidIfTable+".16"),
		RxMulticast: hc(8, ""),
		RxBroadcast: hc(9, ""),
		TxMulticast: hc(12, ""),
		TxBroadcast: hc(13, ""),
		RxErrors:    g(it, oidIfTable+".14"),
		TxErrors:    g(it, oidIfTable+".20"),
		RxDropped:   g(it, oidIfTable+".13"),
		TxDropped:   g(it, oidIfTable+".19"),
	}
	c.RxPackets = hc(7, oidIfTable+".11") + c.RxMulticast + c.RxBroadcast
	c.TxPackets = hc(11, oidIfTable+".17") + c.TxMulticast + c.TxBroadcast
	return c
}

func stpStateName(v int64) string {
	switch v {
	case 1:
		return "disabled"
	case 2:
		return "blocking"
	case 3:
		return "listening"
	case 4:
		return "learning"
	case 5:
		return "forwarding"
	}
	return ""
}

// stpSystem fills the bridge's STP fields. An agent with spanning tree off
// leaves dot1dStpPortTable empty; the bridge fields alone are then no
// evidence that it runs.
func stpSystem(s *devicemodel.System, stp map[string]Value) {
	if len(column(stp, "1.3.6.1.2.1.17.2.15.1.3")) == 0 {
		s.STPMode = "none"
		return
	}
	s.STPMode = "rstp"
	s.STPPriority = int(stp["1.3.6.1.2.1.17.2.2.0"].Int())
	s.STPTopologyChanges = int(stp["1.3.6.1.2.1.17.2.4.0"].Int())
	// The root as the root port hears it (dot1dStpPortDesignatedRoot):
	// an MSTP agent reports its regional root in dot1dStpDesignatedRoot,
	// which is itself when it is alone in its region.
	root := stp["1.3.6.1.2.1.17.2.5.0"].Bytes
	if rp := stp["1.3.6.1.2.1.17.2.7.0"].Int(); rp > 0 {
		if r := stp[fmt.Sprintf("1.3.6.1.2.1.17.2.15.1.6.%d", rp)].Bytes; len(r) == 8 {
			root = r
		}
	}
	if len(root) == 8 {
		s.STPRoot = macString(root[2:])
	}
	if ticks := stp["1.3.6.1.2.1.17.2.3.0"].Int(); ticks > 0 {
		s.STPLastTopologyChange = time.Now().Add(-time.Duration(ticks) * 10 * time.Millisecond)
	}
}

// macTable reads Q-BRIDGE's table when the agent has one (it carries the
// VLAN) and BRIDGE-MIB's otherwise, learned entries only. The switch's own
// address is left out.
func macTable(fdb, qfdb map[string]Value, index func(int) int, self string) []devicemodel.MACEntry {
	var out []devicemodel.MACEntry
	add := func(mac string, vlan, bp int) {
		if mac == "" || mac == self || bp == 0 {
			return
		}
		out = append(out, devicemodel.MACEntry{MAC: mac, VLAN: vlan, PortIndex: index(bp)})
	}
	if len(qfdb) > 0 {
		for oid, port := range qfdb {
			rest, ok := strings.CutPrefix(oid, oidQFdb+".2.")
			if !ok || qfdb[oidQFdb+".3."+rest].Int() != 3 {
				continue
			}
			fdbID, macOID, _ := strings.Cut(rest, ".")
			vlan, _ := strconv.Atoi(fdbID)
			add(macFromOID(macOID), vlan, int(port.Int()))
		}
	} else {
		for oid, port := range fdb {
			macOID, ok := strings.CutPrefix(oid, oidFdb+".2.")
			if !ok || fdb[oidFdb+".3."+macOID].Int() != 3 {
				continue
			}
			// BRIDGE-MIB carries no VLAN; 1 is the untagged network.
			add(macFromOID(macOID), 1, int(port.Int()))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PortIndex != out[j].PortIndex {
			return out[i].PortIndex < out[j].PortIndex
		}
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		return out[i].VLAN < out[j].VLAN
	})
	return out
}

// vlans lists the VLANs in dot1qVlanStaticTable; nil when the agent has no
// Q-BRIDGE.
func vlans(egress map[string]Value) []int {
	var out []int
	for vid := range column(egress, oidQEgress) {
		out = append(out, vid)
	}
	sort.Ints(out)
	return out
}

// portVLAN derives a port's mode from Q-BRIDGE membership: one untagged
// VLAN and no tagged ones is access, anything tagged is a trunk.
func portVLAN(bp int, pvid, egress, untagged map[int]Value) devicemodel.PortVLAN {
	if len(egress) == 0 {
		return devicemodel.PortVLAN{}
	}
	pv := devicemodel.PortVLAN{NativeVLAN: int(pvid[bp].Int())}
	var tagged []int
	for vid, e := range egress {
		if !bitSet(e.Bytes, bp) {
			continue
		}
		if bitSet(untagged[vid].Bytes, bp) {
			continue
		}
		tagged = append(tagged, vid)
	}
	sort.Ints(tagged)
	if len(tagged) == 0 {
		pv.Mode = "access"
		return pv
	}
	pv.Mode = "trunk"
	// Tagged on every VLAN the switch has but the native one: all.
	if len(tagged) == len(egress)-1 {
		pv.AllowAll = true
		return pv
	}
	pv.Allowed = append([]int{pv.NativeVLAN}, tagged...)
	sort.Ints(pv.Allowed)
	return pv
}

// lldpNeighbours keys lldpRemTable by local port number, which on the
// agents seen is the bridge port.
func lldpNeighbours(rem map[string]Value) map[int]*devicemodel.Neighbor {
	out := map[int]*devicemodel.Neighbor{}
	for oid, v := range rem {
		rest, ok := strings.CutPrefix(oid, oidLldpRem+".")
		if !ok {
			continue
		}
		parts := strings.Split(rest, ".") // column.timeMark.localPort.index
		if len(parts) != 4 {
			continue
		}
		lp, _ := strconv.Atoi(parts[2])
		n := out[lp]
		if n == nil {
			n = &devicemodel.Neighbor{}
			out[lp] = n
		}
		switch parts[0] {
		case "5":
			n.ChassisID = idString(v.Bytes)
		case "7":
			n.PortID = idString(v.Bytes)
		case "8":
			n.PortDescription = v.String()
		case "9":
			n.SystemName = v.String()
		case "10":
			n.SystemDesc = v.String()
		case "12":
			// lldpRemSysCapEnabled: BITS, bridge(2) and router(4) from the MSB.
			n.IsBridge = bitSet(v.Bytes, 3)
			n.IsRouter = bitSet(v.Bytes, 5)
		}
	}
	return out
}

// idString renders an LLDP id: six bytes as a MAC, printable bytes as text.
func idString(b []byte) string {
	if len(b) == 6 {
		return macString(b)
	}
	return string(b)
}

// bitSet reports whether port n (1-based, MSB first) is set in a PortList.
func bitSet(b []byte, n int) bool {
	i := (n - 1) / 8
	return n >= 1 && i < len(b) && b[i]&(0x80>>uint((n-1)%8)) != 0
}

// column returns the rows of one table column, keyed by the last index.
func column(table map[string]Value, col string) map[int]Value {
	out := map[int]Value{}
	for oid, v := range table {
		rest, ok := strings.CutPrefix(oid, col+".")
		if !ok || strings.Contains(rest, ".") {
			continue
		}
		if n, err := strconv.Atoi(rest); err == nil {
			out[n] = v
		}
	}
	return out
}

func macString(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return net.HardwareAddr(b).String()
}

// physMAC reads ifPhysAddress: six raw bytes from an agent, or the
// colon text snmpwalk renders it as.
func physMAC(v Value) string {
	if len(v.Bytes) == 6 {
		return macString(v.Bytes)
	}
	if hw, err := net.ParseMAC(strings.TrimSpace(v.String())); err == nil && len(hw) == 6 {
		return hw.String()
	}
	return ""
}

// macFromOID turns the six decimal sub-identifiers of a MAC-indexed row
// into a MAC.
func macFromOID(s string) string {
	parts := strings.Split(s, ".")
	if len(parts) != 6 {
		return ""
	}
	b := make([]byte, 6)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return ""
		}
		b[i] = byte(n)
	}
	return macString(b)
}

func enterprise(oid string) string {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(oid, "."), "1.3.6.1.4.1.")
	if !ok {
		return ""
	}
	e, _, _ := strings.Cut(rest, ".")
	return e
}

func portByIndex(ports []devicemodel.Port, i int) *devicemodel.Port {
	for k := range ports {
		if ports[k].Index == i {
			return &ports[k]
		}
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
