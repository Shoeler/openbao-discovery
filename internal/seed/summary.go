package seed

import (
	"fmt"
	"io"
	"strings"
)

// Summary counts the objects the seeder handled, per category, and remembers
// how many of them were created in the current run. On a second run against
// the same cluster the "created" column is expected to be all zeros, which
// is the visible proof that the seeder is idempotent.
type Summary struct {
	order []string
	rows  map[string]*summaryRow
}

type summaryRow struct {
	present int
	created int
}

// NewSummary returns an empty summary.
func NewSummary() *Summary {
	return &Summary{rows: map[string]*summaryRow{}}
}

// Add records one object of the given category. created tells whether the
// object was created in this run (true) or was already present (false).
func (s *Summary) Add(category string, created bool) {
	row, ok := s.rows[category]
	if !ok {
		row = &summaryRow{}
		s.rows[category] = row
		s.order = append(s.order, category)
	}
	row.present++
	if created {
		row.created++
	}
}

// Totals returns the number of objects present and created across all
// categories.
func (s *Summary) Totals() (present, created int) {
	for _, row := range s.rows {
		present += row.present
		created += row.created
	}
	return present, created
}

// snapshot copies the current counters so that changesSince can report what
// a section added.
func (s *Summary) snapshot() map[string]summaryRow {
	copied := make(map[string]summaryRow, len(s.rows))
	for category, row := range s.rows {
		copied[category] = *row
	}
	return copied
}

// changesSince returns one human-readable line for every category that
// gained objects since the snapshot, in first-seen order.
func (s *Summary) changesSince(before map[string]summaryRow) []string {
	var lines []string
	for _, category := range s.order {
		now := *s.rows[category]
		prev := before[category]
		if now.present == prev.present {
			continue
		}
		present := now.present - prev.present
		created := now.created - prev.created
		lines = append(lines, fmt.Sprintf("%s: %d present (%d created in this run, %d already existed)",
			category, present, created, present-created))
	}
	return lines
}

// Render writes the summary as an aligned plain-text table.
func (s *Summary) Render(w io.Writer) {
	const header = "Category"
	width := len(header)
	for _, category := range s.order {
		if len(category) > width {
			width = len(category)
		}
	}
	fmt.Fprintf(w, "  %-*s  %7s  %16s\n", width, header, "Present", "Created this run")
	fmt.Fprintf(w, "  %s  %s  %s\n", strings.Repeat("-", width), strings.Repeat("-", 7), strings.Repeat("-", 16))
	for _, category := range s.order {
		row := s.rows[category]
		fmt.Fprintf(w, "  %-*s  %7d  %16d\n", width, category, row.present, row.created)
	}
	present, created := s.Totals()
	fmt.Fprintf(w, "  %s  %s  %s\n", strings.Repeat("-", width), strings.Repeat("-", 7), strings.Repeat("-", 16))
	fmt.Fprintf(w, "  %-*s  %7d  %16d\n", width, "Total", present, created)
}
