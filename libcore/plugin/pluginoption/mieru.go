package pluginoption

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

type flexString string

func (s *flexString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		*s = flexString(str)
		return nil
	}
	var num int64
	if err := json.Unmarshal(trimmed, &num); err == nil {
		*s = flexString(strconv.FormatInt(num, 10))
		return nil
	}
	return fmt.Errorf("expected string or integer, got %s", string(trimmed))
}

type stringList []string

func (s *stringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var items []flexString
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return err
		}
		list := make([]string, len(items))
		for i, item := range items {
			list[i] = string(item)
		}
		*s = list
		return nil
	}
	var single flexString
	if err := single.UnmarshalJSON(trimmed); err != nil {
		return err
	}
	*s = []string{string(single)}
	return nil
}

type MieruOutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	ServerPortRanges badoption.Listable[string] `json:"server_ports,omitempty"`
	Transport        string                     `json:"transport,omitempty"`
	UserName         string                     `json:"username,omitempty"`
	Password         string                     `json:"password,omitempty"`
	Multiplexing     string                     `json:"multiplexing,omitempty"`
	TrafficPattern   string                     `json:"traffic_pattern,omitempty"`
	HandshakeMode    string                     `json:"handshake_mode,omitempty"`
	MTU              int                        `json:"mtu,omitempty"`
}

func firstNonEmptyString(candidates ...string) string {
	for _, c := range candidates {
		if c != "" {
			return c
		}
	}
	return ""
}

func firstNonEmptySlice(candidates ...[]string) []string {
	for _, c := range candidates {
		if len(c) > 0 {
			return c
		}
	}
	return nil
}

func (o *MieruOutboundOptions) UnmarshalJSON(data []byte) error {
	type Alias MieruOutboundOptions
	// Shadow fields that accept either strings, integers, or hyphen/underscore aliases.
	var raw struct {
		Alias
		User            flexString `json:"user,omitempty"`
		Pass            flexString `json:"pass,omitempty"`
		Port            stringList `json:"port,omitempty"`
		ServerPorts     stringList `json:"server_ports,omitempty"`
		ServerPorts1    stringList `json:"server-ports,omitempty"`
		PortRange       stringList `json:"port_range,omitempty"`
		PortRange1      stringList `json:"port-range,omitempty"`
		PortRanges      stringList `json:"port_ranges,omitempty"`
		PortRanges1     stringList `json:"port-ranges,omitempty"`
		HandshakeMode   flexString `json:"handshake_mode,omitempty"`
		HandshakeMode1  flexString `json:"handshake-mode,omitempty"`
		Multiplexing    flexString `json:"multiplexing,omitempty"`
		TrafficPattern  flexString `json:"traffic_pattern,omitempty"`
		TrafficPattern1 flexString `json:"traffic-pattern,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*o = MieruOutboundOptions(raw.Alias)
	o.UserName = firstNonEmptyString(o.UserName, string(raw.User))
	o.Password = firstNonEmptyString(o.Password, string(raw.Pass))
	if len(o.ServerPortRanges) == 0 {
		found := firstNonEmptySlice(
			raw.ServerPorts,
			raw.ServerPorts1,
			raw.PortRange,
			raw.PortRange1,
			raw.PortRanges,
			raw.PortRanges1,
		)
		if len(found) == 0 && o.ServerPort == 0 {
			found = raw.Port
		}
		if len(found) > 0 {
			o.ServerPortRanges = badoption.Listable[string](found)
		}
	}
	o.HandshakeMode = firstNonEmptyString(o.HandshakeMode, string(raw.HandshakeMode), string(raw.HandshakeMode1))
	o.Multiplexing = firstNonEmptyString(o.Multiplexing, string(raw.Multiplexing))
	o.TrafficPattern = firstNonEmptyString(o.TrafficPattern, string(raw.TrafficPattern), string(raw.TrafficPattern1))
	return nil
}
