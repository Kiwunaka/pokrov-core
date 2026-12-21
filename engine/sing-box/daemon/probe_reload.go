package daemon

import (
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"reflect"
	"slices"
)

// Only two owned probes are interchangeable. Compare both parsed profiles
// before touching any live group, including the host's TUN overrides.
func (i *Instance) updateProbeURLs(content string, overrides *OverrideOptions) bool {
	if content == "" || i.sourceProfile == "" || content == i.sourceProfile {
		return false
	}
	old := i.sourceOverrides
	if (old == nil) != (overrides == nil) || old != nil && (old.AutoRedirect != overrides.AutoRedirect || !slices.Equal(old.IncludePackage, overrides.IncludePackage) || !slices.Equal(old.ExcludePackage, overrides.ExcludePackage)) {
		return false
	}
	before, err := parseConfig(i.ctx, i.sourceProfile)
	if err != nil {
		return false
	}
	after, err := parseConfig(i.ctx, content)
	if err != nil {
		return false
	}
	changes := probeURLChanges(before, after)
	if len(changes) == 0 {
		return false
	}
	targets := make(map[*group.URLTest]string)
	for tag, link := range changes {
		outbound, _ := i.instance.Outbound().Outbound(tag)
		target, ok := outbound.(*group.URLTest)
		if !ok {
			return false
		}
		targets[target] = link
	}
	for target, link := range targets {
		target.UpdateProbeURL(link)
	}
	i.sourceProfile = content
	return true
}

func probeURLChanges(before, after option.Options) map[string]string {
	if len(before.Outbounds) != len(after.Outbounds) {
		return nil
	}
	before.RawMessage, after.RawMessage = nil, nil
	changes := make(map[string]string)
	owned := func(s string) bool {
		return s == "" || s == urltest.ProtectedProbeURL || s == urltest.ProtectedReserveProbeURL
	}
	before.Outbounds = slices.Clone(before.Outbounds)
	for n, out := range before.Outbounds {
		a, ok := out.Options.(*option.URLTestOutboundOptions)
		if !ok {
			continue
		}
		b, ok := after.Outbounds[n].Options.(*option.URLTestOutboundOptions)
		if !ok || !owned(a.URL) || !owned(b.URL) || a.URL == b.URL {
			continue
		}
		copyOptions := *a
		copyOptions.URL = b.URL
		before.Outbounds[n].Options = &copyOptions
		changes[out.Tag] = b.URL
	}
	if len(changes) == 0 || !reflect.DeepEqual(before, after) {
		return nil
	}
	return changes
}
