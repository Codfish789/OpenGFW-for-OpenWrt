// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"encoding/json"
	"math"
	"testing"
)

func TestDecodeResponseSanitizesNaNAndInf(t *testing.T) {
	cases := []struct {
		name     string
		prob     float32
		top2     float32
		osr      float32
		weights  [4]float32
		wantAbst bool
	}{
		{
			name:     "NaN prob forces abstain",
			prob:     float32(math.NaN()),
			top2:     0.1,
			osr:      1.0,
			weights:  [4]float32{0.5, float32(math.NaN()), 0.5, 0},
			wantAbst: true,
		},
		{
			name:     "Inf top2_prob forces abstain",
			prob:     0.95,
			top2:     float32(math.Inf(1)),
			osr:      float32(math.Inf(-1)),
			weights:  [4]float32{0, float32(math.Inf(1)), 1, 0},
			wantAbst: true,
		},
		{
			name:     "Out-of-range prob > 1.1 forces abstain",
			prob:     1.5,
			top2:     0.05,
			osr:      0.5,
			weights:  [4]float32{0, 0, 1, 0},
			wantAbst: true,
		},
		{
			name:     "NaN osr forces abstain (never masks as 0.0 on-manifold)",
			prob:     0.96,
			top2:     0.02,
			osr:      float32(math.NaN()),
			weights:  [4]float32{0, 0.4, 0.6, float32(math.Inf(1))},
			wantAbst: true,
		},
		{
			name:     "Valid finite prob and osr stays classified",
			prob:     0.96,
			top2:     0.02,
			osr:      0.45,
			weights:  [4]float32{0, 0.4, 0.6, float32(math.Inf(1))},
			wantAbst: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := Prediction{
				StreamID:        42,
				Status:          StatusClassified,
				Family:          FamilyProxyVLESSReality,
				Prob:            tc.prob,
				Top2Prob:        tc.top2,
				OSRDistance:     tc.osr,
				Window:          WindowEarly,
				ActiveTier:      TierM2,
				ModalityWeights: tc.weights,
				ModelVersion:    "test-v2",
			}
			frame := in.EncodeResponse(nil)
			out, err := DecodeResponse(frame, 6)
			if err != nil {
				t.Fatalf("DecodeResponse error: %v", err)
			}
			if tc.wantAbst {
				if out.Status != StatusAbstain || out.AbstainReason != "invalid_float" {
					t.Fatalf("expected StatusAbstain(invalid_float), got status=%s reason=%q", out.Status, out.AbstainReason)
				}
			} else {
				if out.Status != StatusClassified {
					t.Fatalf("expected StatusClassified, got %s", out.Status)
				}
			}
			if math.IsNaN(float64(out.Prob)) || math.IsInf(float64(out.Prob), 0) ||
				math.IsNaN(float64(out.Top2Prob)) || math.IsInf(float64(out.Top2Prob), 0) ||
				math.IsNaN(float64(out.Margin)) || math.IsInf(float64(out.Margin), 0) ||
				math.IsNaN(float64(out.OSRDistance)) || math.IsInf(float64(out.OSRDistance), 0) {
				t.Fatalf("decoded prediction still contains non-finite float: %+v", out)
			}
			if _, err := json.Marshal(out); err != nil {
				t.Fatalf("json.Marshal failed on sanitized prediction: %v", err)
			}
		})
	}
}
