package version

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		in   string
		want Version
		ok   bool
	}{
		{"1.22", Version{1, 22}, true},
		{"go1.21", Version{1, 21}, true},
		{"go1.22.3", Version{1, 22}, true},
		{"1.21rc1", Version{1, 21}, true},
		{"1.22.0-20230801", Version{1, 22}, true},
		{"", Version{}, false},
		{"1", Version{}, false},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if c.ok && err != nil {
			t.Errorf("Parse(%q) unexpected error %v", c.in, err)
			continue
		}
		if !c.ok {
			if err == nil {
				t.Errorf("Parse(%q) expected error", c.in)
			}
			continue
		}
		if got != c.want {
			t.Errorf("Parse(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestAtLeast(t *testing.T) {
	v22 := Version{1, 22}
	v21 := Version{1, 21}
	if !v22.AtLeast(v22) {
		t.Error("1.22 >= 1.22 should hold")
	}
	if !v22.AtLeast(v21) {
		t.Error("1.22 >= 1.21 should hold")
	}
	if v21.AtLeast(v22) {
		t.Error("1.21 >= 1.22 should not hold")
	}
}

func TestBuildFloorExpressions(t *testing.T) {
	// Concatenation keeps these from being read as build constraints on
	// this test file itself.
	legacyTag := "// " + "+build go1.22"
	legacyOrTag := "// " + "+build go1.20 go1.23"
	cases := []struct {
		name   string
		source string
		want   Version
		raw    string
	}{
		{
			"simple",
			"//go:build go1.22\n\npackage x\n",
			Version{1, 22}, "//go:build go1.22",
		},
		{
			"and takes max",
			"//go:build go1.20 && linux\n\npackage x\n",
			Version{1, 20}, "",
		},
		{
			"or takes min",
			"//go:build (go1.20 && linux) || (go1.23 && darwin)\n\npackage x\n",
			Version{1, 20}, "",
		},
		{
			"negation ignored",
			"//go:build !go1.22\n\npackage x\n",
			Version{}, "",
		},
		{
			"no go tag",
			"//go:build linux && amd64\n\npackage x\n",
			Version{}, "",
		},
		{
			"legacy plus build",
			"\n" + legacyTag + "\n\npackage x\n",
			Version{1, 22}, "// +build go1.22",
		},
		{
			"legacy or",
			"\n" + legacyOrTag + "\n\npackage x\n",
			Version{1, 20}, "",
		},
		{
			"constraint after package ignored",
			"package x\n//go:build go1.22\n",
			Version{}, "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, raw := BuildFloor(c.source)
			if got != c.want {
				t.Errorf("floor = %v, want %v", got, c.want)
			}
			if c.raw != "" && raw != c.raw {
				t.Errorf("raw = %q, want %q", raw, c.raw)
			}
		})
	}
}

func TestBuildFloorMultipleLinesAreANDed(t *testing.T) {
	src := "//go:build go1.20\n//go:build go1.23\n\npackage x\n"
	got, _ := BuildFloor(src)
	if got != (Version{1, 23}) {
		t.Fatalf("want go1.23 as the higher combined floor, got %v", got)
	}
}
