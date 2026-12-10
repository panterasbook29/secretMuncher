// Package locctx describes the text around one secret location: what the
// report's false-positive rules need, captured from the blob at scan time so
// ranking stays deterministic and never needs the mirrors.
package locctx

import (
	"encoding/json"
)

// Ctx is the context of one finding location. The zero value means unknown.
type Ctx struct {
	// Kind of the blob: text, utf16, binary, too_big (over the read limit) or missing.
	Kind string `json:"kind"`
	// Literal: the value occurs literally in the (decoded) blob text.
	Literal bool `json:"literal,omitempty"`
	// Line holding the value, clipped to 240 bytes before and 160 after the value.
	Line string `json:"line,omitempty"`
	// Prev and Next: up to 3 lines before and after, each clipped to 240 bytes.
	Prev []string `json:"prev,omitempty"`
	Next []string `json:"next,omitempty"`
	// Keys: the key name in front of each occurrence of the value on the line:
	// an XML tag `<(\w[\w.-]*)[^>]*>\s*$`, else the last identifier
	// `([A-Za-z_][\w.-]*)\W{0,4}$` before the value.
	Keys []string `json:"keys,omitempty"`
	// RunLen: length of the maximal [A-Za-z0-9+/=_-] run containing the value
	// (across line breaks for base64 blocks); RunHead: its first 16 chars.
	RunLen  int    `json:"run_len,omitempty"`
	RunHead string `json:"run_head,omitempty"`
	// Armor: label of the -----BEGIN X----- block enclosing the value (before
	// its END), e.g. "PGP PUBLIC KEY BLOCK", including the SSH2 4-dash form
	// "---- BEGIN SSH2 PUBLIC KEY ----" (label "SSH2 PUBLIC KEY").
	Armor string `json:"armor,omitempty"`
	// SSHField: the value is field 2 of an ssh-*/ecdsa-*/sk-* public key line.
	SSHField bool `json:"ssh_field,omitempty"`
	// AWSNearby: a 40-char [A-Za-z0-9/+] token within 5 lines of the value.
	AWSNearby bool `json:"aws_nearby,omitempty"`
	// PEMAfterKey: when the match ends at a BEGIN ... PRIVATE KEY marker,
	// whether at least 64 base64 body chars follow before the END marker.
	PEMAfterKey *bool `json:"pem_after_key,omitempty"`
	// Keygen: a sibling file in the same directory generates this file
	// (openssl genrsa/genpkey/req -new/req -x509/ecparam -genkey with
	// -keyout/-out <basename>, or ssh-keygen -f <basename>) on one line.
	Keygen bool `json:"keygen,omitempty"`
	// CertNames: subject CN and SAN DNS names of a same-stem sibling
	// .crt/.pem/.cer certificate.
	CertNames []string `json:"cert_names,omitempty"`
	// VendorDir: a path component is a versioned third-party directory
	// (name-1.2.3, name-v1.2, name-git-abc1234) holding LICENSE*/COPYING*/NOTICE*.
	VendorDir bool `json:"vendor_dir,omitempty"`
	// B64Head: first 8 chars of a .b64/.base64/.hex file.
	B64Head string `json:"b64head,omitempty"`
	// BlobInHead: binary blobs only: the blob id at HEAD:path equals the
	// finding's blob id (archives cannot be searched for the value).
	BlobInHead *bool `json:"blob_in_head,omitempty"`
	// InParent: forks only, when the parent repo is mirrored: the finding's
	// commit exists in the parent (an upstream commit, proven).
	InParent *bool `json:"in_parent,omitempty"`
}

// Input is what Compute needs: the blob and cheap accessors for its directory.
type Input struct {
	Blob    []byte // the file at the finding's commit; nil if unknown
	TooBig  bool   // over the read limit
	Missing bool   // the path does not exist at that commit
	File    string // repo-relative path
	Value   string // the secret value
	Match   string // the scanner's match text (gitleaks), may be empty
	Line    int    // 1-based line from the scanner, 0 if unknown
	// Sibling reads a small file in the same directory at the same commit.
	Sibling func(name string) ([]byte, bool)
	// SiblingNames lists the files in the same directory at the same commit.
	SiblingNames []string
	// HasLicense reports whether a repo-relative directory holds
	// LICENSE*, COPYING* or NOTICE* at the same commit.
	HasLicense func(dir string) bool
}

// Compute derives the context of one location. It is pure: all I/O is done
// by the caller through Input.
func Compute(in Input) Ctx {
	return compute(in)
}

// Marshal encodes a context for the finding.ctx column.
func Marshal(c Ctx) string {
	b, _ := json.Marshal(c)
	return string(b)
}

// Parse decodes a finding.ctx column; nil when empty or invalid.
func Parse(s string) *Ctx {
	if s == "" {
		return nil
	}
	var c Ctx
	if json.Unmarshal([]byte(s), &c) != nil {
		return nil
	}
	return &c
}
