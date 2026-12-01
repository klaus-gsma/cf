package app

import (
	"encoding/json"
	"testing"
)

func TestSettingsJSONEqualComparesJSONNumbersExactly(t *testing.T) {
	tests := []struct {
		name        string
		left, right json.Number
		want        bool
	}{
		{
			name:  "adjacent integers above float64 precision",
			left:  json.Number("9007199254740992"),
			right: json.Number("9007199254740993"),
			want:  false,
		},
		{
			name:  "distinct high precision decimals",
			left:  json.Number("0.123456789012345678901"),
			right: json.Number("0.123456789012345678902"),
			want:  false,
		},
		{
			name:  "equivalent decimal form",
			left:  json.Number("1"),
			right: json.Number("1.000"),
			want:  true,
		},
		{
			name:  "equivalent exponent form",
			left:  json.Number("1000"),
			right: json.Number("1e3"),
			want:  true,
		},
		{
			name:  "equivalent signed zero",
			left:  json.Number("-0"),
			right: json.Number("0.0e10"),
			want:  true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := settingsJSONEqual(test.left, test.right); got != test.want {
				t.Fatalf("settingsJSONEqual(%s, %s) = %t, want %t", test.left, test.right, got, test.want)
			}
		})
	}
}
