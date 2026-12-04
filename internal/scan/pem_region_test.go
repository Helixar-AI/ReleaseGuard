package scan

import (
	"encoding/base64"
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

	bodyShapeLine := syntheticPEMBodyShapeLine(t)
	restartedLines := []string{begin}
	restartedWant := [][][2]int{nil}
	for range 498 {
		restartedLines = append(restartedLines, "plain filler line")
		restartedWant = append(restartedWant, [][2]int{{0, len("plain filler line")}})
	}
	restartedLines = append(restartedLines, begin)
	restartedWant = append(restartedWant, nil)
	restartedBodyLine := bodyShapeLine[:32]
	for range 10 {
		restartedLines = append(restartedLines, restartedBodyLine)
		restartedWant = append(restartedWant, [][2]int{{0, len(restartedBodyLine)}})
	}
	restartedLines = append(restartedLines, end)
	restartedWant = append(restartedWant, nil)

	longBodyLines := []string{begin}
	longBodyWant := [][][2]int{nil}
	for range 600 {
		longBodyLines = append(longBodyLines, bodyShapeLine)
		longBodyWant = append(longBodyWant, [][2]int{{0, len(bodyShapeLine)}})
	}
	longBodyLines = append(longBodyLines, end)
	longBodyWant = append(longBodyWant, nil)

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
		{name: "begin marker restarts line count", lines: restartedLines, want: restartedWant},
		{name: "body-shaped lines extend long block", lines: longBodyLines, want: longBodyWant},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker := pemTracker{}
			mismatches := 0
			firstMismatch := -1
			for i, line := range test.lines {
				got := tracker.line(line)
				if !reflect.DeepEqual(got, test.want[i]) {
					mismatches++
					if firstMismatch == -1 {
						firstMismatch = i
					}
				}
			}
			if mismatches > 0 {
				t.Errorf("%d line ranges mismatched; first mismatch at line %d", mismatches, firstMismatch)
			}
		})
	}
}

func TestPEMTracker_StrayBeginExpiresAfterNoBodyLines(t *testing.T) {
	tracker := pemTracker{}
	tracker.line(pemTestMarker("BEGIN", "PRIVATE KEY"))
	for range 500 {
		tracker.line("plain filler line")
	}
	if inside := tracker.line("outside"); len(inside) != 0 {
		t.Errorf("plain line after the limit returned %d inside ranges", len(inside))
	}
}

func pemTestMarker(kind, label string) string {
	return strings.Join([]string{"-----", kind, " ", label, "-----"}, "")
}

func syntheticPEMBodyShapeLine(t *testing.T) string {
	t.Helper()
	line := base64.StdEncoding.EncodeToString(make([]byte, 48))
	if len(line) != 64 {
		t.Fatal("body-shaped fixture has an unexpected length")
	}
	return line
}
