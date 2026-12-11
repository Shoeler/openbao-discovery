package seed

import (
	"strings"
	"testing"
)

func TestSummaryCountsAndOrder(t *testing.T) {
	sum := NewSummary()
	sum.Add("ACL policies", true)
	sum.Add("ACL policies", false)
	before := sum.snapshot()
	sum.Add("Transit keys", true)
	sum.Add("ACL policies", true)

	if present, created := sum.Totals(); present != 4 || created != 3 {
		t.Fatalf("Totals() = %d, %d; want 4, 3", present, created)
	}

	changes := sum.changesSince(before)
	want := []string{
		"ACL policies: 1 present (1 created in this run, 0 already existed)",
		"Transit keys: 1 present (1 created in this run, 0 already existed)",
	}
	if strings.Join(changes, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changesSince() =\n%s\nwant\n%s", strings.Join(changes, "\n"), strings.Join(want, "\n"))
	}

	var out strings.Builder
	sum.Render(&out)
	rendered := out.String()
	if strings.Index(rendered, "ACL policies") > strings.Index(rendered, "Transit keys") {
		t.Errorf("categories are not rendered in first-seen order:\n%s", rendered)
	}
	for _, fragment := range []string{"Category", "Present", "Created this run", "Total"} {
		if !strings.Contains(rendered, fragment) {
			t.Errorf("rendered summary lacks %q:\n%s", fragment, rendered)
		}
	}
}
