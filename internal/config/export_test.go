package config

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

// TestExportRefusesWhatAnchordRefuses: anchord reads the rendered block with -config
// and will not start on one it refuses, and the supervisor would retry that start for
// ever. Each of these is refused here instead, naming the field.
func TestExportRefusesWhatAnchordRefuses(t *testing.T) {
	good := func() *Export {
		return &Export{Enabled: true, Endpoint: "collector:4317", Metrics: true}
	}

	if err := good().Validate(); err != nil {
		t.Fatalf("a good block was refused: %v", err)
	}

	for name, tc := range map[string]struct {
		set  func(*Export)
		says string
	}{
		"no port":                       {func(e *Export) { e.Endpoint = "collector" }, "host:port"},
		"empty host":                    {func(e *Export) { e.Endpoint = ":4317" }, "host:port"},
		"whitespace in host":            {func(e *Export) { e.Endpoint = " collector:4317" }, "host:port"},
		"port zero":                     {func(e *Export) { e.Endpoint = "collector:0" }, "valid port"},
		"non-numeric port":              {func(e *Export) { e.Endpoint = "collector:abc" }, "valid port"},
		"a URL":                         {func(e *Export) { e.Endpoint = "https://collector:4317" }, "rather than a URL"},
		"a negative interval":           {func(e *Export) { e.MetricIntervalNanos = -1 }, "negative"},
		"a negative timeout":            {func(e *Export) { e.ExportTimeoutNanos = -1 }, "negative"},
		"a negative shutdown timeout":   {func(e *Export) { e.ShutdownTimeoutNanos = -1 }, "negative"},
		"a header with no name":         {func(e *Export) { e.Headers = map[string]string{"": "x"} }, "no name"},
		"a certificate without its key": {func(e *Export) { e.ClientCert = &Secret{Path: "client.pem"} }, "go together"},
		"a key without its certificate": {func(e *Export) { e.ClientKey = &Secret{Inline: []byte("pem")} }, "go together"},
		"no signal":                     {func(e *Export) { e.Metrics = false }, "export.flows"},
		"NaN trace sample ratio":        {func(e *Export) { e.TraceSampleRatio = math.NaN() }, "traceSampleRatio"},
		"negative trace sample ratio":   {func(e *Export) { e.TraceSampleRatio = -0.1 }, "traceSampleRatio"},
		"high trace sample ratio":       {func(e *Export) { e.TraceSampleRatio = 1.5 }, "traceSampleRatio"},
		"inf trace sample ratio":        {func(e *Export) { e.TraceSampleRatio = math.Inf(1) }, "traceSampleRatio"},
	} {
		t.Run(name, func(t *testing.T) {
			e := good()
			tc.set(e)

			err := e.Validate()
			if err == nil {
				t.Fatal("accepted")
			}

			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the refusal should say %q; it said: %v", tc.says, err)
			}
		})
	}

	// Flows alone is a signal: anchord exports them as logs of their own.
	flows := good()
	flows.Metrics, flows.Flows = false, true

	if err := flows.Validate(); err != nil {
		t.Errorf("a flows-only export was refused: %v", err)
	}

	// Off is off: nothing but the file's own shape is checked.
	if err := (&Export{Endpoint: "collector"}).Validate(); err != nil {
		t.Errorf("a disabled block was refused for its endpoint: %v", err)
	}

	// anchord loads the client pair only over TLS.
	half := good()
	half.Insecure, half.ClientCert = true, &Secret{Path: "client.pem"}

	if err := half.Validate(); err != nil {
		t.Errorf("half a client pair was refused on a plaintext export, which never loads it: %v", err)
	}
}

// TestExportReadsAsAnchordDoes: the block is read as protojson reads an ExportConfig,
// so one pasted from an anchord config -- in either of its names, with its int64s as
// strings -- means the same here, and a field anchord would refuse is refused rather
// than dropped.
func TestExportReadsAsAnchordDoes(t *testing.T) {
	var e Export

	err := json.Unmarshal([]byte(`{
		"enabled": true, "endpoint": "collector:4317", "metrics": true, "flows": true,
		"metricIntervalNanos": "60000000000", "export_timeout_nanos": 6e10,
		"trace_sample_ratio": "0.25", "log_level": -4, "serviceName": null,
		"ca_cert": {"inline": "-_8"}, "clientCert": {"path": "client.pem"}
	}`), &e)
	if err != nil {
		t.Fatalf("anchord's own form was refused: %v", err)
	}

	want := Export{
		Enabled: true, Endpoint: "collector:4317", Metrics: true, Flows: true,
		MetricIntervalNanos: 60e9, ExportTimeoutNanos: 60e9, TraceSampleRatio: 0.25, LogLevel: -4,
		CACert: &Secret{Inline: []byte{0xfb, 0xff}}, ClientCert: &Secret{Path: "client.pem"},
	}

	if !reflect.DeepEqual(e, want) {
		t.Errorf("read %+v\nwant %+v", e, want)
	}

	// What conflux writes reads back the same.
	b, _ := json.Marshal(want)

	var again Export
	if err := json.Unmarshal(b, &again); err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("conflux's own rendering read back as %+v, %v", again, err)
	}

	for name, in := range map[string]string{
		"an unknown field":            `{"endpiont": "collector:4317"}`,
		"one field by both names":     `{"serviceName": "a", "service_name": "b"}`,
		"one field twice":             `{"logs": true, "logs": false}`,
		"a fraction for an int64":     `{"metricIntervalNanos": "1.5"}`,
		"a padded number string":      `{"metricIntervalNanos": " 5"}`,
		"a boolean for an int64":      `{"logLevel": true}`,
		"an int64 past 64 bits":       `{"cardinalityLimit": "9223372036854775808"}`,
		"a secret given two ways":     `{"caCert": {"inline": "cGVt", "path": "ca.pem"}}`,
		"an unknown field in secret":  `{"caCert": {"file": "ca.pem"}}`,
		"a ratio that is not a ratio": `{"traceSampleRatio": "NaN"}`,
	} {
		if err := json.Unmarshal([]byte(in), new(Export)); err == nil {
			t.Errorf("%s was accepted: %s", name, in)
		} else if name == "an unknown field" && !strings.Contains(err.Error(), "is not a field anchord knows") {
			t.Errorf("%s error = %v, want anchord wording", name, err)
		}
	}
}

// TestProtoInt64ExtremeExponent: scientific notation with huge exponents must be
// resolved or rejected without asking big.Rat to compute 10^|exp|.
func TestProtoInt64ExtremeExponent(t *testing.T) {
	padded := `"1e` + strings.Repeat("0", 100000) + `50000"`

	for _, in := range []string{`"1e999999999"`, `"1e-999999999"`, `1e999999999`, `1e-999999999`, `"1e100000"`, `"1e-100000"`, padded} {
		if got, err := protoInt64(json.RawMessage(in)); err == nil {
			t.Errorf("protoInt64(%s) = %d, want an error", in, got)
		}
	}

	for _, in := range []string{`"0e999999999"`, `"0.0e-999999999"`, `"-0e999999999"`, `0e999999999`} {
		got, err := protoInt64(json.RawMessage(in))
		if err != nil || got != 0 {
			t.Errorf("protoInt64(%s) = %d, %v; want 0, nil", in, got, err)
		}
	}

	// Verify exponents within big.Rat's own 1e6 cap (including leading-zero padded exponents)
	// are rejected before big.Rat allocates 10^exp.
	for name, raw := range map[string]json.RawMessage{
		"plain":  json.RawMessage(`"1e100000"`),
		"padded": json.RawMessage(padded),
	} {
		allocs := testing.AllocsPerRun(100, func() {
			_, _ = protoInt64(raw)
		})
		if allocs > 25 {
			t.Errorf("protoInt64(%s) did %.0f allocs/run, want <= 25 (must reject before big.Rat)", name, allocs)
		}
	}
}

func TestProtoNumberRejectsQuotedNull(t *testing.T) {
	if got, err := protoNumber(json.RawMessage(`"null"`)); err == nil {
		t.Fatalf(`protoNumber("null") = %q, nil; want error`, got)
	}
}

func TestExportMapValidation(t *testing.T) {
	for name, in := range map[string]string{
		"headers null value":                  `{"headers": {"x-a": null}}`,
		"headers duplicate key":               `{"headers": {"x-a": "1", "x-a": "2"}}`,
		"headers non-string value":            `{"headers": {"x-a": 1}}`,
		"headers not an object":               `{"headers": ["a"]}`,
		"resourceAttributes null value":       `{"resourceAttributes": {"k": null}}`,
		"resourceAttributes duplicate key":    `{"resourceAttributes": {"k": "1", "k": "2"}}`,
		"resourceAttributes non-string value": `{"resourceAttributes": {"k": true}}`,
		"resourceAttributes not an object":    `{"resourceAttributes": "x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(in), new(Export)); err == nil {
				t.Errorf("%s was accepted: %s", name, in)
			}
		})
	}

	var good Export
	if err := json.Unmarshal([]byte(`{"headers":{"x-a":"1"},"resourceAttributes":{"env":"prod"}}`), &good); err != nil {
		t.Fatalf("valid maps rejected: %v", err)
	}
	want := Export{
		Headers:            map[string]string{"x-a": "1"},
		ResourceAttributes: map[string]string{"env": "prod"},
	}
	if !reflect.DeepEqual(good, want) {
		t.Errorf("read %+v, want %+v", good, want)
	}

	var empty Export
	if err := json.Unmarshal([]byte(`{"headers":{},"resourceAttributes":{}}`), &empty); err != nil {
		t.Fatalf("empty maps rejected: %v", err)
	}
	if empty.Headers == nil || len(empty.Headers) != 0 {
		t.Errorf("empty headers = %#v, want non-nil empty map", empty.Headers)
	}
	if empty.ResourceAttributes == nil || len(empty.ResourceAttributes) != 0 {
		t.Errorf("empty resourceAttributes = %#v, want non-nil empty map", empty.ResourceAttributes)
	}

	if _, err := protoFields([]byte(`{"enabled":true`), exportNames, "anchord"); err == nil {
		t.Error("protoFields accepted object missing closing '}', want error")
	}
	if _, err := protoFields([]byte(`{`), exportNames, "anchord"); err == nil {
		t.Error("protoFields accepted unclosed '{', want error")
	}
	if _, err := protoStringMap(json.RawMessage(`{"a":"b"`)); err == nil {
		t.Error("protoStringMap accepted object missing closing '}', want error")
	}
	if _, err := protoStringMap(json.RawMessage(`{`)); err == nil {
		t.Error("protoStringMap accepted unclosed '{', want error")
	}
}
