package scan

import (
	"reflect"
	"strings"
	"testing"
)

func TestPEMTracker_Table(t *testing.T) {
	begin := pemTestMarker("BEGIN", "PRIVATE KEY")
	end := pemTestMarker("END", "PRIVATE KEY")
	differentEnd := pemTestMarker("END", "CERTIFICATE")

	separateLine := []string{"before", begin, "body", end, "after"}
	separateLineWant := [][][2]int{nil, nil, {{0, len("body")}}, nil, nil}

	sameLine := "x" + begin + "body" + end + "y"
	sameLineWant := [][][2]int{{{len("x") + len(begin), strings.Index(sameLine, end)}}}

	longBlockLines := []string{begin}
	longBlockWant := [][][2]int{nil}
	for range 500 {
		longBlockLines = append(longBlockLines, "body")
		longBlockWant = append(longBlockWant, [][2]int{{0, len("body")}})
	}
	longBlockLines = append(longBlockLines, "after")
	longBlockWant = append(longBlockWant, nil)

	differentLabelLines := []string{begin, "body", "before" + differentEnd, "after"}
	differentLabelWant := [][][2]int{
		nil,
		{{0, len("body")}},
		{{0, len("before")}},
		nil,
	}

	carriedLine := "before" + begin + "body" + end + "after"
	carriedLineWant := [][][2]int{
		nil,
		{{0, len("before")}, {len("before") + len(begin), strings.Index(carriedLine, end)}},
	}

	crlfLines := []string{begin + "\r", "body\r", end + "\r"}
	crlfWant := [][][2]int{nil, {{0, len("body\r")}}, nil}

	twoBlocks := "x" + begin + "first" + end + "y" + begin + "second" + end + "z"
	firstEnd := strings.Index(twoBlocks, end)
	secondBegin := strings.Index(twoBlocks[firstEnd+len(end):], begin) + firstEnd + len(end)
	secondEnd := strings.Index(twoBlocks[secondBegin+len(begin):], end) + secondBegin + len(begin)
	twoBlocksWant := [][][2]int{{
		{len("x") + len(begin), firstEnd},
		{secondBegin + len(begin), secondEnd},
	}}

	tests := []struct {
		name  string
		lines []string
		want  [][][2]int
	}{
		{name: "separate lines", lines: separateLine, want: separateLineWant},
		{name: "begin and end on one line", lines: []string{sameLine}, want: sameLineWant},
		{name: "500-line limit", lines: longBlockLines, want: longBlockWant},
		{name: "end label differs", lines: differentLabelLines, want: differentLabelWant},
		{name: "marker text excluded from carried range", lines: []string{begin, carriedLine}, want: carriedLineWant},
		{name: "CRLF content", lines: crlfLines, want: crlfWant},
		{name: "two blocks on one line", lines: []string{twoBlocks}, want: twoBlocksWant},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker := pemTracker{}
			for i, line := range test.lines {
				got := tracker.line(line)
				if !reflect.DeepEqual(got, test.want[i]) {
					t.Errorf("line %d returned %d ranges, want %d", i, len(got), len(test.want[i]))
				}
			}
		})
	}
}

func pemTestMarker(kind, label string) string {
	return strings.Join([]string{"-----", kind, " ", label, "-----"}, "")
}
