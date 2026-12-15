package main

import "testing"

func TestStripANSI(t *testing.T) {
	cases := []struct {
		chunks []string
		want   string
	}{
		{[]string{"hola"}, "hola"},
		{[]string{"\x1b[31;1mboom\x1b[0m"}, "boom"},
		// secuencia partida entre dos escrituras
		{[]string{"a\x1b[3", "1;1mb\x1b", "[0mc"}, "abc"},
		{[]string{"ñ \x1b[0má"}, "ñ á"},
	}
	for _, c := range cases {
		w := &frameWriter{}
		got := ""
		for _, ch := range c.chunks {
			got += string(w.stripANSI([]byte(ch)))
		}
		if got != c.want {
			t.Errorf("%q: obtuve %q, esperaba %q", c.chunks, got, c.want)
		}
	}
}
