// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func buildTestBundle(t *testing.T, priv ed25519.PrivateKey, schemaHash string, tamperArtifact bool) string {
	t.Helper()
	tcpLGB := []byte("mock-lightgbm-tcp-model-v2")
	udpLGB := []byte("mock-lightgbm-udp-model-v2")
	onnxBytes := []byte("mock-onnx-int8-m2-model-v2")
	centroids := []byte("0 0.05 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")

	manifest := BundleManifest{
		Format:               "ogml2",
		Version:              "v2.1.0-test",
		ActiveTier:           "M2",
		EscalatePolicy:       "gray_only",
		SchemaHash:           schemaHash,
		ExtractorVersion:     FeatureExtractorVersion,
		ExtractorFingerprint: fmt.Sprintf("0x%016x", ComputeExtractorFingerprint()),
		IntelProfile:         FeatureIntelProfile,
		OSRThreshold:         2.75,
		TargetHardware:       "IPQ9570_ARMv8.0-A_NEON_2GB",
		Classes:              append([]string(nil), CanonicalClassOrder...),
		Files: map[string]string{
			"m1_tcp.lgb":           sha256Hex(tcpLGB),
			"m1_udp.lgb":           sha256Hex(udpLGB),
			"multimodal_int8.onnx": sha256Hex(onnxBytes),
			"osr_centroids.tsv":    sha256Hex(centroids),
		},
	}
	mBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sig := BundleSignature{
		SHA256:        sha256Hex(mBytes),
		Ed25519SigHex: hex.EncodeToString(ed25519.Sign(priv, mBytes)),
	}
	sBytes, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	if tamperArtifact {
		onnxBytes = append(onnxBytes, 'X')
	}

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	addFile := func(name string, data []byte) {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	addFile("manifest.json", mBytes)
	addFile("manifest.sig.json", sBytes)
	addFile("m1_tcp.lgb", tcpLGB)
	addFile("m1_udp.lgb", udpLGB)
	addFile("multimodal_int8.onnx", onnxBytes)
	addFile("osr_centroids.tsv", centroids)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "test.ogml2")
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func writeTestPubKeyPEM(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	p := filepath.Join(t.TempDir(), "pub.pem")
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyAndActivateSignedBundle(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestPubKeyPEM(t, pub)
	validSchema := fmt.Sprintf("0x%016x", ComputeSchemaHash())

	// 1. Valid Ed25519-signed bundle activates cleanly.
	bundle := buildTestBundle(t, priv, validSchema, false)
	activeDir := filepath.Join(t.TempDir(), "active")
	act, err := VerifyAndActivateBundle(bundle, pubPath, activeDir, true)
	if err != nil {
		t.Fatalf("expected valid signed bundle to activate, got error: %v", err)
	}
	if !act.VerifiedEd25519 || act.PubKeySHA256 == "" || act.Version != "v2.1.0-test" || act.ActiveTier != "M2" || act.ONNXPath == "" || act.OSRCentroidsPath == "" {
		t.Fatalf("unexpected activated metadata: %+v", act)
	}
	if _, err := os.Stat(filepath.Join(activeDir, "activated.json")); err != nil {
		t.Fatalf("expected activated.json in active dir: %v", err)
	}
	// Shell-sourced env.sh must NO LONGER be generated (direct JSON parsing eliminates shell injection).
	if _, err := os.Stat(filepath.Join(activeDir, "env.sh")); err == nil {
		t.Fatalf("env.sh must not be emitted; sidecar parses activated.json directly")
	}

	// 2. Tampered artifact inside signed bundle MUST be rejected AND preserve previous active release!
	tampered := buildTestBundle(t, priv, validSchema, true)
	if _, err := VerifyAndActivateBundle(tampered, pubPath, activeDir, true); err == nil {
		t.Fatalf("expected tampered artifact to be rejected by SHA-256 check")
	}
	// Verify the previously verified release in activeDir remained intact after failed activation!
	rawPrev, err := os.ReadFile(filepath.Join(activeDir, "activated.json"))
	if err != nil {
		t.Fatalf("failed activation corrupted previous verified release: %v", err)
	}
	var prevAct ActivatedBundle
	if err := json.Unmarshal(rawPrev, &prevAct); err != nil || prevAct.BundleSHA256 != act.BundleSHA256 {
		t.Fatalf("previous verified release changed after failed activation: got %+v want %s", prevAct, act.BundleSHA256)
	}

	// 3. Wrong Ed25519 public key MUST be rejected!
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPubPath := writeTestPubKeyPEM(t, pub2)
	if _, err := VerifyAndActivateBundle(bundle, wrongPubPath, filepath.Join(t.TempDir(), "a3"), true); err == nil {
		t.Fatalf("expected bundle signed by different key to fail Ed25519 verification")
	}

	// 4. Schema hash drift MUST be rejected!
	driftBundle := buildTestBundle(t, priv, "0xdeadbeefcafebabe", false)
	if _, err := VerifyAndActivateBundle(driftBundle, pubPath, filepath.Join(t.TempDir(), "a4"), true); err == nil {
		t.Fatalf("expected schema_hash drift bundle to be rejected")
	}
}

func TestBundleTarHardeningAndClassOrderValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestPubKeyPEM(t, pub)
	validSchema := fmt.Sprintf("0x%016x", ComputeSchemaHash())

	writeTar := func(fn func(tw *tar.Writer)) string {
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)
		fn(tw)
		_ = tw.Close()
		_ = gzw.Close()
		p := filepath.Join(t.TempDir(), "bad.ogml2")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Disallowed symlink tar entry MUST be rejected!
	symBundle := writeTar(func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	})
	if _, err := VerifyAndActivateBundle(symBundle, pubPath, filepath.Join(t.TempDir(), "s1"), true); err == nil {
		t.Fatalf("expected symlink tar entry to be rejected")
	}

	// 2. Non-regular tar entry bomb (> maxBundleMembers directory entries) MUST be rejected!
	dirBomb := writeTar(func(tw *tar.Writer) {
		for i := 0; i < maxBundleMembers+5; i++ {
			_ = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d", i), Typeflag: tar.TypeDir})
		}
	})
	if _, err := VerifyAndActivateBundle(dirBomb, pubPath, filepath.Join(t.TempDir(), "s2"), true); err == nil {
		t.Fatalf("expected directory-entry tar bomb to be rejected")
	}

	// 3. Reordered manifest.Classes MUST be rejected!
	badClasses := append([]string(nil), CanonicalClassOrder...)
	badClasses[0], badClasses[1] = badClasses[1], badClasses[0]
	tcpLGB := []byte("mock-lgb")
	manifest := BundleManifest{
		Format:               "ogml2",
		Version:              "v2.1.0-badcls",
		ActiveTier:           "M1",
		EscalatePolicy:       "gray_only",
		SchemaHash:           validSchema,
		ExtractorVersion:     FeatureExtractorVersion,
		ExtractorFingerprint: fmt.Sprintf("0x%016x", ComputeExtractorFingerprint()),
		IntelProfile:         FeatureIntelProfile,
		Classes:              badClasses,
		Files:                map[string]string{"m1_tcp.lgb": sha256Hex(tcpLGB)},
	}
	mBytes, _ := json.Marshal(manifest)
	sBytes, _ := json.Marshal(BundleSignature{
		SHA256:        sha256Hex(mBytes),
		Ed25519SigHex: hex.EncodeToString(ed25519.Sign(priv, mBytes)),
	})
	badClsBundle := writeTar(func(tw *tar.Writer) {
		for name, b := range map[string][]byte{"manifest.json": mBytes, "manifest.sig.json": sBytes, "m1_tcp.lgb": tcpLGB} {
			_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(b))})
			_, _ = tw.Write(b)
		}
	})
	if _, err := VerifyAndActivateBundle(badClsBundle, pubPath, filepath.Join(t.TempDir(), "s3"), true); err == nil {
		t.Fatalf("expected reordered classes manifest to be rejected")
	}

	// 4. Legacy single m1_gbdt.lgb (or missing m1_udp.lgb) MUST be rejected!
	legacyLGB := []byte("legacy-single-lgb")
	legacyManifest := BundleManifest{
		Format:               "ogml2",
		Version:              "v2.1.0-legacy",
		ActiveTier:           "M1",
		EscalatePolicy:       "never",
		SchemaHash:           validSchema,
		ExtractorVersion:     FeatureExtractorVersion,
		ExtractorFingerprint: fmt.Sprintf("0x%016x", ComputeExtractorFingerprint()),
		IntelProfile:         FeatureIntelProfile,
		Classes:              append([]string(nil), CanonicalClassOrder...),
		Files:                map[string]string{"m1_gbdt.lgb": sha256Hex(legacyLGB)},
	}
	lmBytes, _ := json.Marshal(legacyManifest)
	lsBytes, _ := json.Marshal(BundleSignature{
		SHA256:        sha256Hex(lmBytes),
		Ed25519SigHex: hex.EncodeToString(ed25519.Sign(priv, lmBytes)),
	})
	legacyBundle := writeTar(func(tw *tar.Writer) {
		for name, b := range map[string][]byte{"manifest.json": lmBytes, "manifest.sig.json": lsBytes, "m1_gbdt.lgb": legacyLGB} {
			_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(b))})
			_, _ = tw.Write(b)
		}
	})
	if _, err := VerifyAndActivateBundle(legacyBundle, pubPath, filepath.Join(t.TempDir(), "s4"), true); err == nil {
		t.Fatalf("expected legacy m1_gbdt.lgb bundle to be rejected")
	}
}
