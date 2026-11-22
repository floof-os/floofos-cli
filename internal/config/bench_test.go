package config_test

import (
	"fmt"
	"testing"

	. "github.com/floof-os/floofos-cli/internal/config"
)

func benchConfig(size int) []string {
	statements := []string{
		"set protocols bgp asn 64512",
		"set routing-options router-id 10.0.0.1",
		"set hostname CORE-1",
		"set service ssh port 22",
	}

	for i := 0; i < size; i++ {
		name := fmt.Sprintf("peer-%d", i)
		statements = append(statements,
			fmt.Sprintf("set protocols bgp peer %s remote-as %d", name, 65000+i),
			fmt.Sprintf("set protocols bgp peer %s neighbor 192.0.2.%d", name, i%250+1),
			fmt.Sprintf("set protocols bgp peer %s description \"upstream %d\"", name, i),
			fmt.Sprintf("set interface ip address GE%d/0/0 10.%d.0.1/30", i, i%250),
		)
	}

	return statements
}

func BenchmarkKey(b *testing.B) {
	statements := benchConfig(25)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, statement := range statements {
			Key(statement)
		}
	}
}

func BenchmarkDiffUnchanged(b *testing.B) {
	active := benchConfig(50)
	candidate := append([]string{}, active...)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Diff(active, candidate)
	}
}

func BenchmarkDiffOneChange(b *testing.B) {
	active := benchConfig(50)
	candidate := Apply(active, "set protocols bgp asn 65000")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Diff(active, candidate)
	}
}
