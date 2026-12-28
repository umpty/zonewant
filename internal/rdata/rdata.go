// Package rdata turns resource records into one comparable form.
package rdata

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsname"
)

const (
	idLength     = 8
	headerFields = 5
	slack        = 16
)

var errNoData = errors.New("record has no data")

// Value is the data of one record in a form that is equal for equal data.
type Value struct {
	// Key is equal for two values exactly when they mean the same.
	Key string
	// Text is the data as people write it in a zone file.
	Text string
}

// ID is a short name for the value that does not show the value.
func (v Value) ID() string {
	sum := sha256.Sum256([]byte(v.Key))

	return hex.EncodeToString(sum[:])[:idLength]
}

// Normalize returns the comparable form of rr. TTL, case of names, spelling of
// addresses, the way a TXT value is split and the order of SVCB parameters do
// not change it.
func Normalize(rr dns.RR) (Value, error) {
	plain, err := roundTrip(rr)
	if err != nil {
		return Value{}, err
	}

	lowerNames(plain)

	tidy(plain)

	plain.Header().Ttl = 0
	plain.Header().Name = "."

	text, err := data(plain)
	if err != nil {
		return Value{}, err
	}

	return Value{Key: dns.TypeToString[plain.Header().Rrtype] + " " + text, Text: text}, nil
}

func data(rr dns.RR) (string, error) {
	parts := strings.SplitN(rr.String(), "\t", headerFields)
	if len(parts) < headerFields {
		return "", errNoData
	}

	return parts[headerFields-1], nil
}

//nolint:ireturn // the type of the record depends on the data
func roundTrip(rr dns.RR) (dns.RR, error) {
	buffer := make([]byte, dns.Len(rr)+slack)

	end, err := dns.PackRR(dns.Copy(rr), buffer, 0, nil, false)
	if err != nil {
		return nil, fmt.Errorf("pack %s: %w", rr.Header().Name, err)
	}

	plain, _, err := dns.UnpackRR(buffer[:end], 0)
	if err != nil {
		return nil, fmt.Errorf("unpack %s: %w", rr.Header().Name, err)
	}

	return plain, nil
}

func tidy(rr dns.RR) {
	if typed, ok := rr.(*dns.TXT); ok {
		typed.Txt = []string{strings.Join(typed.Txt, "")}
	}

	if typed, ok := rr.(*dns.SPF); ok {
		typed.Txt = []string{strings.Join(typed.Txt, "")}
	}

	if typed, ok := rr.(*dns.CAA); ok {
		typed.Tag = strings.ToLower(typed.Tag)
	}

	if typed, ok := rr.(*dns.SVCB); ok {
		sortParameters(typed.Value)
	}

	if typed, ok := rr.(*dns.HTTPS); ok {
		sortParameters(typed.Value)
	}
}

func sortParameters(values []dns.SVCBKeyValue) {
	slices.SortStableFunc(values, func(a, b dns.SVCBKeyValue) int {
		return int(a.Key()) - int(b.Key())
	})
}

func lowerNames(rr dns.RR) {
	lowerStruct(reflect.ValueOf(rr).Elem())
}

func lowerStruct(value reflect.Value) {
	kind := value.Type()

	for index := range kind.NumField() {
		field := value.Field(index)
		tag := kind.Field(index).Tag.Get("dns")

		switch {
		case kind.Field(index).Anonymous && field.Kind() == reflect.Struct:
			lowerStruct(field)
		case (tag == "domain-name" || tag == "cdomain-name") && field.Kind() == reflect.String && field.CanSet():
			field.SetString(dnsname.Canon(field.String()))
		}
	}
}
