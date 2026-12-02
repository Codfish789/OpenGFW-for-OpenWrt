// SPDX-License-Identifier: GPL-3.0-or-later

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
	onnxBytes := []byte("mock-onnx-int8-m2-model-v2")
	centroids := []byte("0 0.05 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")

	manifest := BundleManifest{
		Format:         "ogml2",
		Version:        "v2.1.0-test",
		ActiveTier:     "M2",
		EscalatePolicy: "gray_only",
		SchemaHash:     schemaHash,
		TargetHardware: "IPQ9570_ARMv8.0-A_NEON_2GB",
		Files: map[string]string{
			"m1_tcp.lgb":          sha256Hex(tcpLGB),
			"multimodal_int8.onnx": sha256Hex(onnxBytes),
			"osr_centroids.tsv":   sha256Hex(centroids),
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
	if !act.VerifiedEd25519 || act.Version != "v2.1.0-test" || act.ActiveTier != "M2" || act.ONNXPath == "" || act.OSRCentroidsPath == "" {
		t.Fatalf("unexpected activated metadata: %+v", act)
	}
	if _, err := os.Stat(filepath.Join(activeDir, "env.sh")); err != nil {
		t.Fatalf("expected env.sh in active dir: %v", err)
	}

	// 2. Tampered artifact inside signed bundle MUST be rejected!
	tampered := buildTestBundle(t, priv, validSchema, true)
	if _, err := VerifyAndActivateBundle(tampered, pubPath, filepath.Join(t.TempDir(), "a2"), true); err == nil {
		t.Fatalf("expected tampered artifact to be rejected by SHA-256 check")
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
