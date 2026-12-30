package detector

import (
	"github.com/ravisastryk/secureprompt/internal/models"
	"github.com/ravisastryk/secureprompt/internal/textnorm"
)

// DetectNormalized runs detect on content and on each normalized view of it
// (escapes decoded, invisible characters neutralized). Locations always refer
// to content, so the rewriter redacts the original, still-escaped bytes.
//
// A rule that already fired on an earlier form is not reported twice. The one
// exception is a match that covers more of the content than the earlier one
// did (a key cut short by an escape), which replaces it so that redaction
// removes the whole value.
func DetectNormalized(content string, detect func(string) []models.Finding) []models.Finding {
	type rule struct {
		category         models.DetectionCategory
		findType, detail string
	}

	findings := detect(content)
	for _, view := range textnorm.Views(content) {
		known := make(map[rule][]int, len(findings))
		for i, f := range findings {
			k := rule{f.Category, f.Type, f.Detail}
			known[k] = append(known[k], i)
		}
		for _, f := range detect(view.Text) {
			if f.Location != nil && f.Location.End > f.Location.Start {
				start, end := view.Span(f.Location.Start, f.Location.End)
				f.Location = &models.Location{Start: start, End: end}
			}
			earlier := known[rule{f.Category, f.Type, f.Detail}]
			if len(earlier) == 0 {
				findings = append(findings, f)
				continue
			}
			for _, i := range earlier {
				if covers(f.Location, findings[i].Location) {
					findings[i] = f
					break
				}
			}
		}
	}
	return findings
}

// covers reports whether outer strictly contains inner.
func covers(outer, inner *models.Location) bool {
	return outer != nil && inner != nil &&
		outer.Start <= inner.Start && outer.End >= inner.End &&
		outer.End-outer.Start > inner.End-inner.Start
}
