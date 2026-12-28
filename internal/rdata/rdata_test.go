package rdata_test

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/rdata"
)

const addressRecord = "a.test. IN A 192.0.2.1"

func value(t *testing.T, line string) rdata.Value {
	t.Helper()

	rr, err := dns.NewRR(line)
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}

	got, err := rdata.Normalize(rr)
	if err != nil {
		t.Fatalf("normalize %q: %v", line, err)
	}

	return got
}

func TestEqualData(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, left, right string }{
		{"ttl", "a.test. 300 IN A 192.0.2.1", "a.test. 60 IN A 192.0.2.1"},
		{"owner case", "A.TEST. IN A 192.0.2.1", addressRecord},
		{"ipv6 spelling", "a.test. IN AAAA 2001:0DB8:0:0:0:0:0:1", "a.test. IN AAAA 2001:db8::1"},
		{"target case", "a.test. IN MX 10 Mail.Example.COM.", "a.test. IN MX 10 mail.example.com."},
		{"split text", `a.test. IN TXT "v=spf1 " "include:x.test ~all"`, `a.test. IN TXT "v=spf1 include:x.test ~all"`},
		{"split text elsewhere", `a.test. IN TXT "v=spf" "1 include:x.test ~all"`, `a.test. IN TXT "v=spf1 " "include:x.test ~all"`},
		{"escaped digits", `a.test. IN TXT "a\098c"`, `a.test. IN TXT "abc"`},
		{"unknown spelling of a known type", "a.test. IN TYPE1 \\# 4 C0000201", addressRecord},
		{"parameter order", "a.test. IN HTTPS 1 . ipv4hint=192.0.2.1 alpn=h2", "a.test. IN HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1"},
		{"caa tag case", `a.test. IN CAA 0 issue "ca.test"`, `a.test. IN CAA 0 ISSUE "ca.test"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if left, right := value(t, test.left), value(t, test.right); left.Key != right.Key {
				t.Errorf("%q and %q differ: %q and %q", test.left, test.right, left.Key, right.Key)
			}
		})
	}
}

func TestDifferentData(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, left, right string }{
		{"address", addressRecord, "a.test. IN A 192.0.2.2"},
		{"preference", "a.test. IN MX 10 m.test.", "a.test. IN MX 20 m.test."},
		{"text", `a.test. IN TXT "one"`, `a.test. IN TXT "two"`},
		{"alpn order", "a.test. IN HTTPS 1 . alpn=h2,h3", "a.test. IN HTTPS 1 . alpn=h3,h2"},
		{"type", addressRecord, `a.test. IN TXT "192.0.2.1"`},
		{"case of text", `a.test. IN TXT "Abc"`, `a.test. IN TXT "abc"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if left, right := value(t, test.left), value(t, test.right); left.Key == right.Key {
				t.Errorf("%q and %q are the same: %q", test.left, test.right, left.Key)
			}
		})
	}
}

func TestIDHidesValue(t *testing.T) {
	t.Parallel()

	got := value(t, `a.test. IN TXT "token-123456"`)
	if len(got.ID()) != 8 || got.ID() == "" {
		t.Errorf("ID = %q", got.ID())
	}

	if other := value(t, `a.test. IN TXT "token-123457"`); other.ID() == got.ID() {
		t.Errorf("two values have the same ID %q", got.ID())
	}
}

func TestTextIsTheDataOnly(t *testing.T) {
	t.Parallel()

	if got, want := value(t, "a.test. 300 IN MX 10 Mail.Test.").Text, "10 mail.test."; got != want {
		t.Errorf("Text = %q, want %q", got, want)
	}
}

func FuzzNormalize(f *testing.F) {
	for _, seed := range []string{
		"a.test. IN A 192.0.2.1", `a.test. IN TXT "a" "b\"c\\d\001"`, "a.test. IN MX 10 M.TEST.", "a.test. IN HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1",
		"a.test. IN TYPE65000 \\# 3 010203", "a.test. IN CAA 0 Issue \"x\"", "a.test. IN SRV 1 2 3 T.test.", "a.test. IN AAAA ::1",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, line string) {
		parsed, err := dns.NewRR(line)
		if err != nil || parsed == nil {
			return
		}

		first, err := rdata.Normalize(parsed)
		if err != nil {
			return
		}

		again, err := dns.NewRR("a.test. IN " + dns.TypeToString[parsed.Header().Rrtype] + " " + first.Text)
		if err != nil {
			return
		}

		second, err := rdata.Normalize(again)
		if err != nil || second.Key != first.Key {
			t.Fatalf("%q: the text %q of %q gives %q (%v)", line, first.Text, first.Key, second.Key, err)
		}
	})
}

func TestTargetsInsideHTTPSAreLowerCased(t *testing.T) {
	t.Parallel()

	left, right := value(t, "htt.test. IN HTTPS 0 WWW.many.test."), value(t, "htt.test. IN HTTPS 0 www.many.test.")
	if left.Key != right.Key {
		t.Errorf("%q and %q differ", left.Key, right.Key)
	}

	if one, other := value(t, "a.test. IN SVCB 1 Pool.TEST."), value(t, "a.test. IN SVCB 1 pool.test."); one.Key != other.Key {
		t.Errorf("%q and %q differ", one.Key, other.Key)
	}
}
