package textnorm

import "testing"

func TestDecode(t *testing.T) {
	cases := map[string]string{
		`a\u200Bb`:         "a\u200Bb",
		`a\\\\u200Bb`:      "a\u200Bb", // serialized more than once
		`a\u{200b}b`:       "a\u200Bb",
		`a\U0000200Bb`:     "a\u200Bb",
		`a\xe2\x80\x8bb`:   "a\u200Bb", // UTF-8 bytes
		`\x41\x42`:         "AB",
		`\ud83d\ude00!`:    "\U0001F600!",
		`done\nTODO`:       "done\nTODO",
		`a\bb`:             "a b",
		`say \"hi\"`:       `say "hi"`,
		`C:\users\\config`: `C:\users\\config`, // not escapes
		`\u20`:             `\u20`,
		`\u{}`:             `\u{}`,
		`\xzz`:             `\xzz`,
		`\`:                `\`,
		`plain é`:          "plain é",
	}
	for in, want := range cases {
		if got := Decode(in); got != want {
			t.Errorf("Decode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestViews(t *testing.T) {
	if v := Views(`plain C:\users text`); v != nil {
		t.Errorf("unchanged text should have no views, got %+v", v)
	}
	if v := Views(`a\nb`); len(v) != 1 || v[0].Text != "a\nb" {
		t.Errorf("escape only: got %+v", v)
	}
	v := Views(`a\u200Bb`)
	if len(v) != 2 || v[0].Text != "ab" || v[1].Text != "a b" {
		t.Fatalf("invisible: got %+v", v)
	}
	if s, e := v[0].Span(0, 2); s != 0 || e != len(`a\u200Bb`) {
		t.Errorf("span = %d-%d, want the whole source", s, e)
	}
}

func TestStripEscapedInvisible(t *testing.T) {
	got, n := StripEscapedInvisible(`{"a":"x\u200By\\u202Ez\n"}`)
	if want := `{"a":"xyz\n"}`; got != want || n != 2 {
		t.Errorf("got %q (%d removed), want %q (2)", got, n, want)
	}
}

func FuzzViews(f *testing.F) {
	for _, s := range []string{`a\u200Bb`, `\xe2\x80`, `\ud83d\u`, `\\\`, `\u{1`, "\xff\\n", `\x41\\x`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range Views(s) {
			for i := range len(v.Text) {
				if a, b := v.Span(i, i+1); a < 0 || a >= b || b > len(s) {
					t.Fatalf("Views(%q): byte %d maps to %d-%d", s, i, a, b)
				}
			}
		}
		Decode(s)
		StripEscapedInvisible(s)
	})
}
