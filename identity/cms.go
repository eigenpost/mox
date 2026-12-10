package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// Apple devices show a configuration profile as Verified when it comes wrapped in
// CMS SignedData (RFC 5652) by a certificate they trust. The server's TLS
// certificate for the domain's mail host is one, so a profile signed with it reads
// Verified with that host's name. Only what that needs is here: one signer, SHA-256,
// the content enclosed, and the signed attributes Apple and OpenSSL check.

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

type cmsAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsSignerInfo struct {
	Version     int
	SID         cmsIssuerAndSerial
	Digest      cmsAlgorithm
	SignedAttrs asn1.RawValue
	Signature   cmsAlgorithm
	Value       []byte
}

type cmsEncapsulated struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}

type cmsSignedData struct {
	Version      int
	Digests      asn1.RawValue
	Encapsulated cmsEncapsulated
	Certificates asn1.RawValue
	SignerInfos  asn1.RawValue
}

type cmsContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}

// explicit0 wraps der as a context-specific constructed [0].
func explicit0(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

// set wraps already encoded members as a SET. DER orders a SET OF by the members'
// encodings, which the signature over the signed attributes depends on.
func set(members [][]byte) asn1.RawValue {
	members = slices.Clone(members)
	slices.SortFunc(members, bytes.Compare)
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(members, nil)}
}

func attribute(oid asn1.ObjectIdentifier, value any) ([]byte, error) {
	v, err := asn1.Marshal(value)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}{oid, set([][]byte{v})})
}

// signCMS returns content as CMS SignedData, signed by the first certificate of
// chain with key, the whole chain included so a device can build the path to a
// root it trusts. The key must be RSA or ECDSA, as TLS certificates are.
func signCMS(content []byte, chain [][]byte, key crypto.Signer, now time.Time) ([]byte, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("parsing certificate: %v", err)
	}

	var sigAlg cmsAlgorithm
	var hashOpts crypto.SignerOpts = crypto.SHA256
	switch key.Public().(type) {
	case *rsa.PublicKey:
		sigAlg = cmsAlgorithm{Algorithm: oidRSA, Parameters: asn1.NullRawValue}
	case *ecdsa.PublicKey:
		sigAlg = cmsAlgorithm{Algorithm: oidECDSASHA256}
	default:
		return nil, fmt.Errorf("unsupported key type %T", key.Public())
	}

	digest := sha256.Sum256(content)
	var attrs [][]byte
	for _, a := range []struct {
		oid   asn1.ObjectIdentifier
		value any
	}{
		{oidContentType, oidData},
		// UTCTime, as RFC 5652 asks for dates before 2050.
		{oidSigningTime, now.UTC().Truncate(time.Second)},
		{oidMessageDigest, digest[:]},
	} {
		der, err := attribute(a.oid, a.value)
		if err != nil {
			return nil, fmt.Errorf("encoding signed attribute: %v", err)
		}
		attrs = append(attrs, der)
	}
	signedAttrs := set(attrs)
	// The signature covers the attributes encoded as a SET, though they are stored as
	// an implicit [0].
	toSign, err := asn1.Marshal(signedAttrs)
	if err != nil {
		return nil, err
	}
	attrsDigest := sha256.Sum256(toSign)
	signature, err := key.Sign(rand.Reader, attrsDigest[:], hashOpts)
	if err != nil {
		return nil, fmt.Errorf("signing: %v", err)
	}

	sha := cmsAlgorithm{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	si, err := asn1.Marshal(cmsSignerInfo{
		Version:     1,
		SID:         cmsIssuerAndSerial{asn1.RawValue{FullBytes: leaf.RawIssuer}, leaf.SerialNumber},
		Digest:      sha,
		SignedAttrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedAttrs.Bytes},
		Signature:   sigAlg,
		Value:       signature,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding signer: %v", err)
	}
	shaDER, err := asn1.Marshal(sha)
	if err != nil {
		return nil, err
	}
	octets, err := asn1.Marshal(content)
	if err != nil {
		return nil, err
	}
	sd, err := asn1.Marshal(cmsSignedData{
		Version:      1,
		Digests:      set([][]byte{shaDER}),
		Encapsulated: cmsEncapsulated{oidData, explicit0(octets)},
		// Certificates is an implicit [0] SET OF: the chain as it is, in order.
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bytes.Join(chain, nil)},
		SignerInfos:  set([][]byte{si}),
	})
	if err != nil {
		return nil, fmt.Errorf("encoding signed data: %v", err)
	}
	return asn1.Marshal(cmsContentInfo{oidSignedData, explicit0(sd)})
}
