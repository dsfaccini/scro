package config

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// MaxMetaBytes caps the cloud metadata v1.json payload read at boot.
const MaxMetaBytes = 256 * 1024

// DefaultPrivateMTU is applied to private secondary interfaces when metadata omits mtu.
const DefaultPrivateMTU = 1450

// MinMTU and MaxMTU bound accepted interface MTU values.
const (
	MinMTU = 576
	MaxMTU = 9000
)

var (
	macRe       = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	mtuStringRe = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// FlexMTU unmarshals an interface MTU encoded as either a strict JSON integer
// or an ASCII decimal digit string (for example 1450 or "1450").
type FlexMTU int

// UnmarshalJSON implements json.Unmarshaler strictly without floats, signs,
// whitespace, scientific notation, overflow, or non-digit characters.
func (m *FlexMTU) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty mtu value")
	}
	var raw string
	if trimmed[0] == '"' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return fmt.Errorf("invalid mtu string: %w", err)
		}
		if !mtuStringRe.MatchString(raw) {
			return fmt.Errorf("invalid mtu string %q: must be 1 to 5 ASCII digits", raw)
		}
	} else {
		raw = string(trimmed)
		if !mtuStringRe.MatchString(raw) {
			return fmt.Errorf("invalid mtu %s: must be an integer or decimal digit string", raw)
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid mtu %q: %w", raw, err)
	}
	*m = FlexMTU(n)
	return nil
}

// CloudIPv4 models the IPv4 address block of a metadata interface entry.
type CloudIPv4 struct {
	Address string `json:"address"`
	Netmask string `json:"netmask"`
}

// CloudInterface models one entry in cloud metadata v1.json "interfaces".
type CloudInterface struct {
	NetworkType  string     `json:"network-type"`
	Unconfigured bool       `json:"unconfigured"`
	MAC          string     `json:"mac"`
	IPv4         *CloudIPv4 `json:"ipv4"`
	MTU          *FlexMTU   `json:"mtu"`
}

// CloudMeta models the subset of cloud metadata v1.json consumed at boot.
// Unknown fields are ignored because metadata documents include unrelated keys.
type CloudMeta struct {
	UserData   *string          `json:"user-data"`
	Interfaces []CloudInterface `json:"interfaces"`
}

// PrivateInterface holds validated settings for a private secondary NIC.
type PrivateInterface struct {
	MAC     string
	Address string
	Prefix  int
	MTU     int
}

// ExtractedMeta holds the validated user-data payload and private secondary NICs.
type ExtractedMeta struct {
	UserData          string
	PrivateInterfaces []PrivateInterface
}

func netmaskToPrefix(raw string) (int, error) {
	if raw == "" || strings.Contains(raw, "/") || strings.Contains(raw, "%") {
		return 0, fmt.Errorf("invalid netmask %q", raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return 0, fmt.Errorf("invalid IPv4 netmask %q", raw)
	}
	b := addr.As4()
	mask := binary.BigEndian.Uint32(b[:])
	ones := bits.OnesCount32(mask)
	if ones < 8 || ones > 32 {
		return 0, fmt.Errorf("netmask %q prefix /%d out of range", raw, ones)
	}
	expected := uint32(0xffffffff) << (32 - ones)
	if mask != expected {
		return 0, fmt.Errorf("non-contiguous IPv4 netmask %q", raw)
	}
	return ones, nil
}

func parsePrivateIPv4(raw string) (netip.Addr, error) {
	if raw == "" || strings.Contains(raw, "/") || strings.Contains(raw, "%") {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 address %q", raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 address %q", raw)
	}
	if addr.IsUnspecified() || !addr.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("private interface address %q must be RFC1918 private IPv4", raw)
	}
	return addr, nil
}

// ExtractMeta strictly parses cloud metadata v1.json, requiring non-empty "user-data"
// and validating any configured private secondary IPv4 interfaces.
func ExtractMeta(raw []byte) (ExtractedMeta, error) {
	if len(raw) == 0 {
		return ExtractedMeta{}, errors.New("empty metadata document")
	}
	if len(raw) > MaxMetaBytes {
		return ExtractedMeta{}, fmt.Errorf("metadata document exceeds %d bytes", MaxMetaBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var meta CloudMeta
	if err := dec.Decode(&meta); err != nil {
		return ExtractedMeta{}, fmt.Errorf("parse metadata JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ExtractedMeta{}, errors.New("unexpected trailing data in metadata JSON")
	}
	if meta.UserData == nil || strings.TrimSpace(*meta.UserData) == "" {
		return ExtractedMeta{}, errors.New("metadata missing non-empty user-data")
	}

	seenMAC := make(map[string]struct{})
	var privs []PrivateInterface
	for i, iface := range meta.Interfaces {
		if iface.NetworkType != "private" || iface.Unconfigured {
			continue
		}
		mac := strings.ToLower(iface.MAC)
		if !macRe.MatchString(mac) {
			return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: invalid mac %q", i, iface.MAC)
		}
		if _, dup := seenMAC[mac]; dup {
			return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: duplicate mac %q", i, mac)
		}
		seenMAC[mac] = struct{}{}
		if iface.IPv4 == nil {
			return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: missing ipv4 block", i)
		}
		addr, err := parsePrivateIPv4(iface.IPv4.Address)
		if err != nil {
			return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: %w", i, err)
		}
		prefix, err := netmaskToPrefix(iface.IPv4.Netmask)
		if err != nil {
			return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: %w", i, err)
		}
		mtu := DefaultPrivateMTU
		if iface.MTU != nil {
			val := int(*iface.MTU)
			if val < MinMTU || val > MaxMTU {
				return ExtractedMeta{}, fmt.Errorf("interfaces[%d]: mtu %d out of range [%d..%d]", i, val, MinMTU, MaxMTU)
			}
			mtu = val
		}
		privs = append(privs, PrivateInterface{
			MAC:     mac,
			Address: addr.String(),
			Prefix:  prefix,
			MTU:     mtu,
		})
	}
	return ExtractedMeta{
		UserData:          *meta.UserData,
		PrivateInterfaces: privs,
	}, nil
}

// FormatNetScript emits POSIX shell commands that configure validated private secondary
// NICs by matching their MAC address against /sys/class/net/<nic>/address and append
// <nic>=<ip> to $nics (skipping the NIC holding the default-route public $ip).
func FormatNetScript(ifaces []PrivateInterface) string {
	var b strings.Builder
	b.WriteString("# Generated by scro-config extract-meta.\n")
	if len(ifaces) == 0 {
		return b.String()
	}
	b.WriteString("_scro_bb=\"${BB:-/usr/local/sbin/busybox}\"\n")
	for _, p := range ifaces {
		fmt.Fprintf(&b, `for _scro_d in /sys/class/net/*; do
  _scro_nic="${_scro_d##*/}"
  [ "$_scro_nic" = lo ] && continue
  [ -r "$_scro_d/address" ] || continue
  _scro_mac=$("$_scro_bb" tr 'A-F' 'a-f' < "$_scro_d/address")
  [ "$_scro_mac" = "%s" ] || continue
  _scro_cur=$("$_scro_bb" ip -4 -o addr show dev "$_scro_nic" 2>/dev/null | "$_scro_bb" awk '{print $4}' | "$_scro_bb" cut -d/ -f1 | "$_scro_bb" head -n1)
  if [ -n "${ip:-}" ] && [ "$ip" != "none" ] && [ "$_scro_cur" = "$ip" ]; then
    break
  fi
  "$_scro_bb" ip addr replace %s/%d dev "$_scro_nic" || return 1
  "$_scro_bb" ip link set dev "$_scro_nic" mtu %d up || return 1
  case " ${nics:-} " in
    *" $_scro_nic=%s "*) ;;
    *)
      if [ -z "${nics:-}" ] || [ "$nics" = "none" ]; then
        nics="$_scro_nic=%s"
      else
        nics="$nics $_scro_nic=%s"
      fi
      ;;
  esac
  break
done
`, p.MAC, p.Address, p.Prefix, p.MTU, p.Address, p.Address, p.Address)
	}
	return b.String()
}
