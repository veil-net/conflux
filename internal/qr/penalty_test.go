package qr

import "testing"

func TestComputePenaltyN4Symmetry(t *testing.T) {
	const size = 10 // total = 100 modules for exact percentages

	makeGrid := func(darkCount int, invert bool) []bool {
		grid := make([]bool, size*size)
		for i := range grid {
			dark := i < darkCount
			if invert {
				dark = !dark
			}
			grid[i] = dark
		}
		return grid
	}

	cases := []struct {
		name      string
		darkCount int
		wantN4    int
		wantBase  int // N1+N2+N3 when known explicitly
	}{
		{"40_vs_60", 40, 20, 120 + 216},
		{"45_vs_55", 45, 10, 0},
		{"0_vs_100", 0, 100, 160 + 243},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			low := computePenalty(makeGrid(tc.darkCount, false), size)
			high := computePenalty(makeGrid(tc.darkCount, true), size)
			if low != high {
				t.Errorf("N4 asymmetry: %d%% penalty=%d, %d%% penalty=%d",
					tc.darkCount, low, 100-tc.darkCount, high)
			}
			if tc.wantBase > 0 {
				want := tc.wantBase + tc.wantN4
				if low != want {
					t.Errorf("%d%% penalty=%d, want %d (base=%d + N4=%d)",
						tc.darkCount, low, want, tc.wantBase, tc.wantN4)
				}
			}
		})
	}
}
