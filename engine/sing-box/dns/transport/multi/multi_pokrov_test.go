package multi

import (
	"context"
	"net"
	"testing"

	dns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
)

type fixedResolver struct {
	adapter.DNSTransport
	reply *dns.Msg
}

func (f fixedResolver) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) { return f.reply, nil }
func TestSerialNoDataRequiresSOA(t *testing.T) {
	first := new(dns.Msg)
	second := new(dns.Msg)
	second.Answer = []dns.RR{&dns.AAAA{AAAA: net.ParseIP("2001:db8::1")}}
	group := Transport{transports: []adapter.DNSTransport{fixedResolver{reply: first}, fixedResolver{reply: second}}}
	if got, _ := group.exchangeSerial(context.Background(), new(dns.Msg)); got != second {
		t.Fatal("accepted empty response")
	}
	first.Ns = []dns.RR{&dns.SOA{}}
	if got, _ := group.exchangeSerial(context.Background(), new(dns.Msg)); got != first {
		t.Fatal("ignored authoritative NODATA")
	}
}
