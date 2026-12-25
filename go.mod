module github.com/mjl-/mox

go 1.26.0

require (
	github.com/emersion/go-ical v0.0.0-20261112170022-46c5b53a1723
	github.com/emersion/go-vcard v0.0.0-20241024213814-c9703dde27ff
	github.com/emersion/go-webdav v0.0.0-00010101000000-000000000000
	github.com/go-webauthn/webauthn v0.17.4
	github.com/mjl-/adns v0.0.0-20260809141028-22f885debe71
	github.com/mjl-/autocert v0.0.0-20260807073006-86291c3fc55e
	github.com/mjl-/flate v0.0.0-20250221133712-6372d09eb978
	github.com/prometheus/client_golang v1.18.0
	github.com/russross/blackfriday/v2 v2.1.0
	go.etcd.io/bbolt v1.3.13
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/text v0.45.0
	rsc.io/qr v0.2.0
	xmjl.nl/bstore v0.0.12
	xmjl.nl/sconf v0.0.10
	xmjl.nl/sherpa v0.7.0
	xmjl.nl/sherpadoc v0.0.19
	xmjl.nl/sherpaprom v0.0.3
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.2.6 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/matttproud/golang_protobuf_extensions/v2 v2.0.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/prometheus/client_model v0.5.0 // indirect
	github.com/prometheus/common v0.45.0 // indirect
	github.com/prometheus/procfs v0.12.0 // indirect
	github.com/teambition/rrule-go v1.8.2 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	google.golang.org/protobuf v1.36.10 // indirect
	xmjl.nl/sherpats v0.0.7 // indirect
	xmjl.nl/xfmt v0.0.3 // indirect
)

tool (
	xmjl.nl/sherpadoc/cmd/sherpadoc
	xmjl.nl/sherpats/cmd/sherpats
)

replace github.com/emersion/go-webdav => ../go-webdav
