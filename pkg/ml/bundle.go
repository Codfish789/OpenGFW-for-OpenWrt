// SPDX-License-Identifier: GPL-3.0-or-later

package ml

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxBundleMemberBytes = 64 * 1024 * 1024 // 64 MiB safety cap per model file

// BundleManifest matches the canonical JSON manifest signed inside `.ogml2` archives.
type BundleManifest struct {
	Format         string            `json:"format"`
	Version        string            `json:"version"`
	ActiveTier     string            `json:"active_tier"`
	EscalatePolicy string            `json:"escalate_policy"`
	SchemaHash     string            `json:"schema_hash"`
	TargetHardware string            `json:"target_hardware"`
	Classes        []string          `json:"classes"`
	Files          map[string]string `json:"files"`
}

// BundleSignature carries the manifest SHA-256 and Ed25519 detached signature hex.
type BundleSignature struct {
	SHA256        string `json:"sha256"`
	Ed25519SigHex string `json:"ed25519_sig_hex,omitempty"`
}

// ActivatedBundle describes a cryptographically verified `.ogml2` model bundle extracted
// cleanly into an active runtime directory for `opengfw-ml`.
type ActivatedBundle struct {
	Version          string `json:"version"`
	ActiveTier       string `json:"active_tier"`
	EscalatePolicy   string `json:"escalate_policy"`
	SchemaHash       string `json:"schema_hash"`
	BundleSHA256     string `json:"bundle_sha256"`
	VerifiedEd25519  bool   `json:"verified_ed25519"`
	ActiveDir        string `json:"active_dir"`
	TCPLGBPath       string `json:"tcp_lgb_path,omitempty"`
	UDPLGBPath       string `json:"udp_lgb_path,omitempty"`
	ONNXPath         string `json:"onnx_path,omitempty"`
	OSRCentroidsPath string `json:"osr_centroids_path,omitempty"`
	GoldenParityPath string `json:"golden_parity_path,omitempty"`
}

func loadEd25519PublicKey(pemPath string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, fmt.Errorf("read ed25519 public key %q: %w", pemPath, err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("ed25519 public key %q is not valid PEM", pemPath)
	}
	pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ed25519 public key %q: %w", pemPath, err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key %q is not Ed25519", pemPath)
	}
	return pub, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isSafeArchiveName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/") {
		return false
	}
	return true
}

// VerifyAndActivateBundle verifies the `.ogml2` Ed25519 signature (when requireSignature is true),
// canonical `schema_hash`, and per-file SHA-256 digests, then extracts verified artifacts into
// `activeDir` and writes `env.sh` + `activated.json` for `opengfw-ml` and `opengfwd`.
func VerifyAndActivateBundle(bundlePath, pubKeyPEMPath, activeDir string, requireSignature bool) (*ActivatedBundle, error) {
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("read bundle %q: %w", bundlePath, err)
	}
	bundleHash := sha256Hex(bundleBytes)

	gzr, err := gzip.NewReader(strings.NewReader(string(bundleBytes)))
	if err != nil {
		return nil, fmt.Errorf("open gzip bundle %q: %w", bundlePath, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	members := make(map[string][]byte, 8)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry in %q: %w", bundlePath, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if !isSafeArchiveName(hdr.Name) {
			return nil, fmt.Errorf("unsafe archive member name %q in %q", hdr.Name, bundlePath)
		}
		if hdr.Size < 0 || hdr.Size > maxBundleMemberBytes {
			return nil, fmt.Errorf("archive member %q exceeds size cap (%d bytes)", hdr.Name, hdr.Size)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxBundleMemberBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read archive member %q: %w", hdr.Name, err)
		}
		if int64(len(data)) > maxBundleMemberBytes {
			return nil, fmt.Errorf("archive member %q exceeded size cap", hdr.Name)
		}
		members[hdr.Name] = data
	}

	manifestBytes, ok := members["manifest.json"]
	if !ok {
		return nil, errors.New("bundle missing manifest.json")
	}
	sigBytes, ok := members["manifest.sig.json"]
	if !ok {
		return nil, errors.New("bundle missing manifest.sig.json")
	}

	var manifest BundleManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	var sig BundleSignature
	if err := json.Unmarshal(sigBytes, &sig); err != nil {
		return nil, fmt.Errorf("parse manifest.sig.json: %w", err)
	}

	if manifest.Format != "ogml2" {
		return nil, fmt.Errorf("unsupported bundle format %q (expected ogml2)", manifest.Format)
	}
	expectedSchema := fmt.Sprintf("0x%016x", ComputeSchemaHash())
	if !strings.EqualFold(strings.TrimSpace(manifest.SchemaHash), expectedSchema) {
		return nil, fmt.Errorf("schema_hash mismatch: bundle=%q runtime=%q", manifest.SchemaHash, expectedSchema)
	}
	actualManifestHash := sha256Hex(manifestBytes)
	if !strings.EqualFold(actualManifestHash, strings.TrimSpace(sig.SHA256)) {
		return nil, fmt.Errorf("manifest sha256 mismatch: got %s want %s", actualManifestHash, sig.SHA256)
	}

	verifiedEd25519 := false
	if requireSignature || (pubKeyPEMPath != "" && sig.Ed25519SigHex != "") {
		if pubKeyPEMPath == "" {
			return nil, errors.New("ed25519 signature verification required but public key path is empty")
		}
		if strings.TrimSpace(sig.Ed25519SigHex) == "" {
			return nil, errors.New("bundle manifest.sig.json missing ed25519_sig_hex")
		}
		pub, err := loadEd25519PublicKey(pubKeyPEMPath)
		if err != nil {
			return nil, err
		}
		rawSig, err := hex.DecodeString(strings.TrimSpace(sig.Ed25519SigHex))
		if err != nil || len(rawSig) != ed25519.SignatureSize {
			return nil, errors.New("malformed ed25519 signature hex in manifest.sig.json")
		}
		if !ed25519.Verify(pub, manifestBytes, rawSig) {
			return nil, errors.New("ed25519 signature verification FAILED (bundle tampered or wrong key)")
		}
		verifiedEd25519 = true
	}

	// Verify EVERY file declared in manifest.Files against its SHA-256 BEFORE writing anything!
	if len(manifest.Files) == 0 {
		return nil, errors.New("bundle manifest declares zero model artifacts")
	}
	for name, wantHash := range manifest.Files {
		if !isSafeArchiveName(name) {
			return nil, fmt.Errorf("manifest references unsafe file name %q", name)
		}
		data, exists := members[name]
		if !exists {
			return nil, fmt.Errorf("manifest artifact %q missing from bundle", name)
		}
		gotHash := sha256Hex(data)
		if !strings.EqualFold(gotHash, strings.TrimSpace(wantHash)) {
			return nil, fmt.Errorf("artifact %q sha256 mismatch: got %s want %s", name, gotHash, wantHash)
		}
	}

	if err := os.MkdirAll(activeDir, 0o750); err != nil {
		return nil, fmt.Errorf("create active dir %q: %w", activeDir, err)
	}
	stageDir := activeDir + ".staging"
	_ = os.RemoveAll(stageDir)
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	writeAtomic := func(name string, data []byte) (string, error) {
		tmp := filepath.Join(stageDir, name)
		dst := filepath.Join(activeDir, name)
		if err := os.WriteFile(tmp, data, 0o640); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, dst); err != nil {
			// Cross-device fallback
			if err2 := os.WriteFile(dst, data, 0o640); err2 != nil {
				return "", err2
			}
		}
		return dst, nil
	}

	tier := strings.ToUpper(strings.TrimSpace(manifest.ActiveTier))
	if tier == "" {
		tier = "M1"
	}
	escPol := strings.TrimSpace(manifest.EscalatePolicy)
	if escPol == "" {
		escPol = "gray_only"
	}

	act := &ActivatedBundle{
		Version:         manifest.Version,
		ActiveTier:      tier,
		EscalatePolicy:  escPol,
		SchemaHash:      manifest.SchemaHash,
		BundleSHA256:    bundleHash,
		VerifiedEd25519: verifiedEd25519,
		ActiveDir:       activeDir,
	}

	if _, err := writeAtomic("manifest.json", manifestBytes); err != nil {
		return nil, err
	}
	for name := range manifest.Files {
		dst, err := writeAtomic(name, members[name])
		if err != nil {
			return nil, fmt.Errorf("activate artifact %q: %w", name, err)
		}
		switch name {
		case "m1_tcp.lgb":
			act.TCPLGBPath = dst
		case "m1_udp.lgb":
			act.UDPLGBPath = dst
		case "multimodal_int8.onnx", "multimodal.onnx":
			if act.ONNXPath == "" || name == "multimodal_int8.onnx" {
				act.ONNXPath = dst
			}
		case "osr_centroids.tsv":
			act.OSRCentroidsPath = dst
		case "golden_parity.tsv":
			act.GoldenParityPath = dst
		}
	}

	// Write shell-safe env.sh & activated.json for opengfw-ml.init and opengfwd status reporting.
	actJSON, _ := json.MarshalIndent(act, "", "  ")
	if _, err := writeAtomic("activated.json", actJSON); err != nil {
		return nil, err
	}
	envContent := fmt.Sprintf(
		"# Auto-generated by opengfwd ml-activate (verified=%v)\n"+
			"ACTIVE_VERSION=%q\n"+
			"ACTIVE_TIER=%q\n"+
			"ACTIVE_ESCALATE_POLICY=%q\n"+
			"ACTIVE_BUNDLE_SHA256=%q\n"+
			"ACTIVE_TCP_LGB=%q\n"+
			"ACTIVE_UDP_LGB=%q\n"+
			"ACTIVE_ONNX=%q\n"+
			"ACTIVE_OSR_CENTROIDS=%q\n"+
			"ACTIVE_GOLDEN_PARITY=%q\n",
		act.VerifiedEd25519,
		act.Version, strings.ToLower(act.ActiveTier), act.EscalatePolicy, act.BundleSHA256,
		act.TCPLGBPath, act.UDPLGBPath, act.ONNXPath, act.OSRCentroidsPath, act.GoldenParityPath,
	)
	if _, err := writeAtomic("env.sh", []byte(envContent)); err != nil {
		return nil, err
	}
	return act, nil
}
