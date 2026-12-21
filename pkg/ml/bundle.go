// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"archive/tar"
	"bytes"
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
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxBundleMemberBytes = 64 * 1024 * 1024  // 64 MiB safety cap per model file
	maxBundleTotalBytes  = 128 * 1024 * 1024 // 128 MiB cumulative decompression cap
	maxBundleMembers     = 64                // Tar-bomb member count cap
)

var safeManifestVersionRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)

// BundleManifest matches the canonical JSON manifest signed inside `.ogml2` archives.
type BundleManifest struct {
	Format               string            `json:"format"`
	Version              string            `json:"version"`
	ActiveTier           string            `json:"active_tier"`
	EscalatePolicy       string            `json:"escalate_policy"`
	SchemaHash           string            `json:"schema_hash"`
	ExtractorVersion     string            `json:"extractor_version,omitempty"`
	ExtractorFingerprint string            `json:"extractor_fingerprint,omitempty"`
	IntelProfile         string            `json:"intel_profile,omitempty"`
	OSRThreshold         float64           `json:"osr_threshold,omitempty"`
	TargetHardware       string            `json:"target_hardware"`
	Classes              []string          `json:"classes"`
	Files                map[string]string `json:"files"`
}

// BundleSignature carries the manifest SHA-256 and Ed25519 detached signature hex.
type BundleSignature struct {
	SHA256        string `json:"sha256"`
	Ed25519SigHex string `json:"ed25519_sig_hex,omitempty"`
}

// ActivatedBundle describes a cryptographically verified `.ogml2` model bundle extracted
// cleanly into an active runtime directory for `opengfw-ml`.
type ActivatedBundle struct {
	Version              string  `json:"version"`
	ActiveTier           string  `json:"active_tier"`
	EscalatePolicy       string  `json:"escalate_policy"`
	SchemaHash           string  `json:"schema_hash"`
	ExtractorVersion     string  `json:"extractor_version,omitempty"`
	ExtractorFingerprint string  `json:"extractor_fingerprint,omitempty"`
	IntelProfile         string  `json:"intel_profile,omitempty"`
	OSRThreshold         float64 `json:"osr_threshold,omitempty"`
	BundleSHA256         string  `json:"bundle_sha256"`
	PubKeySHA256         string  `json:"pubkey_sha256,omitempty"`
	VerifiedEd25519      bool    `json:"verified_ed25519"`
	ActiveDir            string  `json:"active_dir"`
	TCPLGBPath           string  `json:"tcp_lgb_path,omitempty"`
	UDPLGBPath           string  `json:"udp_lgb_path,omitempty"`
	ONNXPath             string  `json:"onnx_path,omitempty"`
	OSRCentroidsPath     string  `json:"osr_centroids_path,omitempty"`
	GoldenParityPath     string  `json:"golden_parity_path,omitempty"`
}

func loadEd25519PublicKey(pemPath string) (ed25519.PublicKey, string, error) {
	f, err := os.Open(pemPath)
	if err != nil {
		return nil, "", fmt.Errorf("open ed25519 public key %q: %w", pemPath, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("stat ed25519 public key %q: %w", pemPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("ed25519 public key %q is not a regular file", pemPath)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024+1))
	if err != nil {
		return nil, "", fmt.Errorf("read ed25519 public key %q: %w", pemPath, err)
	}
	if len(raw) > 64*1024 {
		return nil, "", fmt.Errorf("ed25519 public key %q exceeds 64KiB cap", pemPath)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, "", fmt.Errorf("ed25519 public key %q is not valid PEM", pemPath)
	}
	pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("parse ed25519 public key %q: %w", pemPath, err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, "", fmt.Errorf("public key %q is not Ed25519", pemPath)
	}
	return pub, sha256Hex(raw), nil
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
	if clean != name || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/") || strings.Contains(clean, "\\") {
		return false
	}
	return true
}

// VerifyAndActivateBundle verifies the `.ogml2` Ed25519 signature (when requireSignature is true),
// canonical `schema_hash`, extractor contract, class order, manifest field safety, and per-file
// SHA-256 digests, then extracts the verified bundle into an isolated versioned release directory
// and atomically switches `activeDir` to the new release (preserving any previous release on failure).
// Metadata is written strictly as JSON (`activated.json`) — never executed via shell sourcing.
func VerifyAndActivateBundle(bundlePath, pubKeyPEMPath, activeDir string, requireSignature bool) (*ActivatedBundle, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("open bundle %q: %w", bundlePath, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat bundle %q: %w", bundlePath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("bundle %q is not a regular file", bundlePath)
	}
	if fi.Size() > maxBundleTotalBytes {
		return nil, fmt.Errorf("bundle %q exceeds maximum size cap (%d bytes)", bundlePath, fi.Size())
	}
	bundleBytes, err := io.ReadAll(io.LimitReader(f, maxBundleTotalBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bundle %q: %w", bundlePath, err)
	}
	if int64(len(bundleBytes)) > maxBundleTotalBytes {
		return nil, fmt.Errorf("bundle %q exceeded maximum size cap (%d bytes)", bundlePath, maxBundleTotalBytes)
	}
	bundleHash := sha256Hex(bundleBytes)

	gzr, err := gzip.NewReader(bytes.NewReader(bundleBytes))
	if err != nil {
		return nil, fmt.Errorf("open gzip bundle %q: %w", bundlePath, err)
	}
	defer gzr.Close()

	// Cap total decompressed stream read (headers + padding + payloads) against gzip bombs.
	const maxDecompressedStreamBytes = maxBundleTotalBytes + 2*1024*1024
	tr := tar.NewReader(io.LimitReader(gzr, maxDecompressedStreamBytes))
	members := make(map[string][]byte, 8)
	var totalBytes int64
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry in %q: %w", bundlePath, err)
		}
		entryCount++
		if entryCount > maxBundleMembers {
			return nil, fmt.Errorf("bundle %q exceeds maximum archive member cap (%d)", bundlePath, maxBundleMembers)
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("bundle %q contains disallowed non-regular tar entry %q (type=%d)", bundlePath, hdr.Name, hdr.Typeflag)
		}
		if !isSafeArchiveName(hdr.Name) {
			return nil, fmt.Errorf("unsafe archive member name %q in %q", hdr.Name, bundlePath)
		}
		if _, dup := members[hdr.Name]; dup {
			return nil, fmt.Errorf("duplicate archive member %q in %q", hdr.Name, bundlePath)
		}
		if hdr.Size < 0 || hdr.Size > maxBundleMemberBytes {
			return nil, fmt.Errorf("archive member %q exceeds size cap (%d bytes)", hdr.Name, hdr.Size)
		}
		if totalBytes+hdr.Size > maxBundleTotalBytes {
			return nil, fmt.Errorf("bundle %q exceeds cumulative decompression cap (%d bytes)", bundlePath, maxBundleTotalBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxBundleMemberBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read archive member %q: %w", hdr.Name, err)
		}
		if int64(len(data)) > maxBundleMemberBytes {
			return nil, fmt.Errorf("archive member %q exceeded size cap", hdr.Name)
		}
		totalBytes += int64(len(data))
		if totalBytes > maxBundleTotalBytes {
			return nil, fmt.Errorf("bundle %q exceeded cumulative decompression cap", bundlePath)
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
	manifest.Version = strings.TrimSpace(manifest.Version)
	if !safeManifestVersionRe.MatchString(manifest.Version) {
		return nil, fmt.Errorf("unsafe manifest version %q", manifest.Version)
	}
	tier := strings.ToUpper(strings.TrimSpace(manifest.ActiveTier))
	if tier == "" {
		tier = "M2"
	}
	switch tier {
	case "M1", "M2", "M3", "M4":
	default:
		return nil, fmt.Errorf("unsupported manifest active_tier %q", manifest.ActiveTier)
	}
	escPol := strings.ToLower(strings.TrimSpace(manifest.EscalatePolicy))
	if escPol == "" {
		escPol = "gray_only"
	}
	switch escPol {
	case "gray_only", "mid_plus_gray", "mid_and_gray", "never":
		if escPol == "mid_and_gray" {
			escPol = "mid_plus_gray"
		}
	default:
		return nil, fmt.Errorf("unsupported manifest escalate_policy %q", manifest.EscalatePolicy)
	}

	expectedSchema := fmt.Sprintf("0x%016x", ComputeSchemaHash())
	if !strings.EqualFold(strings.TrimSpace(manifest.SchemaHash), expectedSchema) {
		return nil, fmt.Errorf("schema_hash mismatch: bundle=%q runtime=%q", manifest.SchemaHash, expectedSchema)
	}
	ev := strings.TrimSpace(manifest.ExtractorVersion)
	if ev != FeatureExtractorVersion {
		return nil, fmt.Errorf("extractor_version mismatch: bundle=%q runtime=%q", ev, FeatureExtractorVersion)
	}
	wantFP := fmt.Sprintf("0x%016x", ComputeExtractorFingerprint())
	efp := strings.TrimSpace(manifest.ExtractorFingerprint)
	if !strings.EqualFold(efp, wantFP) {
		return nil, fmt.Errorf("extractor_fingerprint mismatch: bundle=%q runtime=%q", efp, wantFP)
	}
	ip := strings.TrimSpace(manifest.IntelProfile)
	if ip != FeatureIntelProfile {
		return nil, fmt.Errorf("intel_profile mismatch: bundle=%q runtime=%q", ip, FeatureIntelProfile)
	}
	if len(manifest.Classes) != len(CanonicalClassOrder) {
		return nil, fmt.Errorf("manifest classes length %d != expected %d", len(manifest.Classes), len(CanonicalClassOrder))
	}
	for i, wantCls := range CanonicalClassOrder {
		if manifest.Classes[i] != wantCls {
			return nil, fmt.Errorf("manifest classes[%d] = %q, expected %q", i, manifest.Classes[i], wantCls)
		}
	}
	actualManifestHash := sha256Hex(manifestBytes)
	if !strings.EqualFold(actualManifestHash, strings.TrimSpace(sig.SHA256)) {
		return nil, fmt.Errorf("manifest sha256 mismatch: got %s want %s", actualManifestHash, sig.SHA256)
	}

	verifiedEd25519 := false
	pubKeySHA256 := ""
	shouldVerifySig := requireSignature
	if !shouldVerifySig && pubKeyPEMPath != "" && strings.TrimSpace(sig.Ed25519SigHex) != "" {
		if _, statErr := os.Stat(pubKeyPEMPath); statErr == nil {
			shouldVerifySig = true
		}
	}
	if shouldVerifySig {
		if pubKeyPEMPath == "" {
			return nil, errors.New("ed25519 signature verification required but public key path is empty")
		}
		if strings.TrimSpace(sig.Ed25519SigHex) == "" {
			return nil, errors.New("bundle manifest.sig.json missing ed25519_sig_hex")
		}
		pub, pkHash, err := loadEd25519PublicKey(pubKeyPEMPath)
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
		pubKeySHA256 = pkHash
	}

	// Verify EVERY file declared in manifest.Files against its SHA-256 BEFORE writing anything!
	if len(manifest.Files) == 0 {
		return nil, errors.New("bundle manifest declares zero model artifacts")
	}
	hasTCPLGB := false
	hasUDPLGB := false
	hasONNX := false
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
		switch name {
		case "m1_tcp.lgb":
			hasTCPLGB = true
		case "m1_udp.lgb":
			hasUDPLGB = true
		case "m1_gbdt.lgb":
			return nil, errors.New("legacy single m1_gbdt.lgb is unsupported (64-dim TCP vs 48-dim UDP mismatch); bundle must provide separate m1_tcp.lgb and m1_udp.lgb")
		case "multimodal_int8.onnx", "multimodal.onnx":
			hasONNX = true
		}
	}
	if !hasTCPLGB || !hasUDPLGB {
		return nil, errors.New("bundle manifest missing required LightGBM model artifacts (both m1_tcp.lgb and m1_udp.lgb are required)")
	}
	if (tier == "M2" || tier == "M3" || tier == "M4") && !hasONNX {
		return nil, fmt.Errorf("bundle manifest tier=%s missing required ONNX model artifact", tier)
	}

	// Extract ALL verified artifacts into an isolated immutable versioned release directory,
	// then atomically switch `activeDir` to point to the complete release in one operation!
	absActive, err := filepath.Abs(filepath.Clean(activeDir))
	if err != nil {
		return nil, fmt.Errorf("resolve active dir %q: %w", activeDir, err)
	}
	cleanActive := absActive
	parentDir := filepath.Dir(cleanActive)
	releasesDir := filepath.Join(parentDir, "releases")
	if err := os.MkdirAll(releasesDir, 0o750); err != nil {
		return nil, fmt.Errorf("create releases dir %q: %w", releasesDir, err)
	}
	shortHash := bundleHash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	releaseDir := filepath.Join(releasesDir, fmt.Sprintf("rel-%s-%d", shortHash, time.Now().UnixNano()))
	if err := os.MkdirAll(releaseDir, 0o750); err != nil {
		return nil, fmt.Errorf("create release dir %q: %w", releaseDir, err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(releaseDir)
		}
	}()

	writeReleaseFile := func(name string, data []byte) (string, error) {
		dst := filepath.Join(releaseDir, name)
		if err := os.WriteFile(dst, data, 0o640); err != nil {
			return "", err
		}
		return dst, nil
	}

	act := &ActivatedBundle{
		Version:              manifest.Version,
		ActiveTier:           tier,
		EscalatePolicy:       escPol,
		SchemaHash:           manifest.SchemaHash,
		ExtractorVersion:     ev,
		ExtractorFingerprint: efp,
		IntelProfile:         ip,
		OSRThreshold:         manifest.OSRThreshold,
		BundleSHA256:         bundleHash,
		PubKeySHA256:         pubKeySHA256,
		VerifiedEd25519:      verifiedEd25519,
		ActiveDir:            cleanActive,
	}

	if _, err := writeReleaseFile("manifest.json", manifestBytes); err != nil {
		return nil, err
	}
	for name := range manifest.Files {
		dst, err := writeReleaseFile(name, members[name])
		if err != nil {
			return nil, fmt.Errorf("stage artifact %q: %w", name, err)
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

	actJSON, err := json.MarshalIndent(act, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal activated.json: %w", err)
	}
	if _, err := writeReleaseFile("activated.json", actJSON); err != nil {
		return nil, err
	}

	if err := atomicSwitchActiveDir(cleanActive, releaseDir, act); err != nil {
		return nil, err
	}
	cleanupOnErr = false
	pruneOldReleases(releasesDir, filepath.Base(releaseDir), 2)
	return act, nil
}

// atomicSwitchActiveDir switches `activeDir` to `releaseDir` atomically via POSIX symlink
// rename(2) on Linux/Unix, falling back safely to atomic directory rename if symlinks are
// unsupported by the host filesystem (e.g. unprivileged Windows test hosts).
func atomicSwitchActiveDir(activeDir, releaseDir string, act *ActivatedBundle) error {
	absActive, err := filepath.Abs(activeDir)
	if err != nil {
		return fmt.Errorf("abs activeDir: %w", err)
	}
	absRelease, err := filepath.Abs(releaseDir)
	if err != nil {
		return fmt.Errorf("abs releaseDir: %w", err)
	}
	tmpLink := fmt.Sprintf("%s.next.%d", absActive, time.Now().UnixNano())
	_ = os.Remove(tmpLink)
	if err := os.Symlink(absRelease, tmpLink); err == nil {
		// If activeDir already exists as a real non-symlink directory (legacy install),
		// move it aside and restore it if atomic placement fails.
		var backup string
		if st, lerr := os.Lstat(absActive); lerr == nil && st.Mode()&os.ModeSymlink == 0 {
			cand := fmt.Sprintf("%s.legacy.%d", absActive, time.Now().UnixNano())
			if rerr := os.Rename(absActive, cand); rerr == nil {
				backup = cand
			}
		}
		if err := os.Rename(tmpLink, absActive); err == nil {
			if backup != "" {
				_ = os.RemoveAll(backup)
			}
			return nil
		}
		_ = os.Remove(tmpLink)
		if backup != "" {
			_ = os.Rename(backup, absActive)
		}
	}

	// Fallback for filesystems without unprivileged symlinks: rewrite artifact paths relative
	// to activeDir inside releaseDir, then swap releaseDir into activeDir via Rename.
	remapPath := func(p string) string {
		if p == "" {
			return ""
		}
		return filepath.Join(absActive, filepath.Base(p))
	}
	act.TCPLGBPath = remapPath(act.TCPLGBPath)
	act.UDPLGBPath = remapPath(act.UDPLGBPath)
	act.ONNXPath = remapPath(act.ONNXPath)
	act.OSRCentroidsPath = remapPath(act.OSRCentroidsPath)
	act.GoldenParityPath = remapPath(act.GoldenParityPath)
	if actJSON, err := json.MarshalIndent(act, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(absRelease, "activated.json"), actJSON, 0o640)
	}

	prevBackup := fmt.Sprintf("%s.prev.%d", absActive, time.Now().UnixNano())
	hadPrev := false
	if _, err := os.Lstat(absActive); err == nil {
		if err := os.Rename(absActive, prevBackup); err != nil {
			return fmt.Errorf("backup previous active dir: %w", err)
		}
		hadPrev = true
	}
	if err := os.Rename(absRelease, absActive); err != nil {
		if hadPrev {
			_ = os.Rename(prevBackup, absActive)
		}
		return fmt.Errorf("switch active release dir: %w", err)
	}
	if hadPrev {
		_ = os.RemoveAll(prevBackup)
	}
	return nil
}

func pruneOldReleases(releasesDir, keepName string, keepCount int) {
	entries, err := os.ReadDir(releasesDir)
	if err != nil || len(entries) <= keepCount {
		return
	}
	type dirItem struct {
		name string
		mod  time.Time
	}
	var dirs []dirItem
	for _, e := range entries {
		if !e.IsDir() || e.Name() == keepName {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		dirs = append(dirs, dirItem{name: e.Name(), mod: info.ModTime()})
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].mod.After(dirs[j].mod) })
	// Keep `keepName` plus at most (keepCount-1) most recent previous releases.
	for i := keepCount - 1; i < len(dirs); i++ {
		_ = os.RemoveAll(filepath.Join(releasesDir, dirs[i].name))
	}
}
