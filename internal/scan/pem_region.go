package scan

import (
	"regexp"
	"sort"
	"strings"
)

const pemRedaction = "[redacted: PEM block content]"

const pemLineLimit = 500

var (
	pemBeginMarker = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----`)
	pemEndMarker   = regexp.MustCompile(`-----END [A-Z0-9 ]+-----`)
	pemBodyRun     = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)
)

// pemTracker closes a block at END or after 500 consecutive lines without a 40-character base64 run.
type pemTracker struct {
	inBlock             bool
	linesWithoutBodyRun int
}

func (t *pemTracker) line(raw string) (inside [][2]int) {
	wasInBlock := t.inBlock
	begins := pemBeginMarker.FindAllStringIndex(raw, -1)
	ends := pemEndMarker.FindAllStringIndex(raw, -1)

	if wasInBlock {
		if len(ends) == 0 {
			if len(raw) > 0 {
				inside = appendPEMRange(inside, 0, len(raw))
			}
		} else {
			if ends[0][0] > 0 {
				inside = appendPEMRange(inside, 0, ends[0][0])
			}
		}
	}

	lastBegin, lastEnd := -1, -1
	if len(begins) > 0 {
		lastBegin = begins[len(begins)-1][0]
	}
	if len(ends) > 0 {
		lastEnd = ends[len(ends)-1][0]
	}

	for _, begin := range begins {
		regionEnd := len(raw)
		for _, end := range ends {
			if end[0] >= begin[1] {
				regionEnd = end[0]
				break
			}
		}
		if strings.Trim(raw[begin[1]:regionEnd], " \t\r") != "" {
			inside = appendPEMRange(inside, begin[1], regionEnd)
		}
	}

	openedOnLine := lastBegin > lastEnd
	if openedOnLine {
		t.inBlock = true
		t.linesWithoutBodyRun = 0
	} else if lastEnd >= 0 {
		t.inBlock = false
		t.linesWithoutBodyRun = 0
	} else if !wasInBlock && lastBegin < 0 {
		t.linesWithoutBodyRun = 0
	}

	if t.inBlock {
		if pemBodyShapeOnLine(raw, inside) {
			t.linesWithoutBodyRun = 0
		} else if !openedOnLine {
			t.linesWithoutBodyRun++
			if t.linesWithoutBodyRun >= pemLineLimit {
				t.inBlock = false
				t.linesWithoutBodyRun = 0
			}
		}
	}

	return excludePEMMarkers(inside, begins, ends)
}

func excludePEMMarkers(ranges [][2]int, begins, ends [][]int) [][2]int {
	if len(begins)+len(ends) == 0 {
		return ranges
	}
	markers := make([][2]int, 0, len(begins)+len(ends))
	for _, marker := range begins {
		markers = append(markers, [2]int{marker[0], marker[1]})
	}
	for _, marker := range ends {
		markers = append(markers, [2]int{marker[0], marker[1]})
	}
	sort.Slice(markers, func(i, j int) bool {
		return markers[i][0] < markers[j][0]
	})

	var content [][2]int
	for _, region := range ranges {
		cursor := region[0]
		for _, marker := range markers {
			if marker[1] <= cursor {
				continue
			}
			if marker[0] >= region[1] {
				break
			}
			if marker[0] > cursor {
				content = appendPEMRange(content, cursor, marker[0])
			}
			if marker[1] > cursor {
				cursor = marker[1]
			}
			if cursor >= region[1] {
				break
			}
		}
		if cursor < region[1] {
			content = appendPEMRange(content, cursor, region[1])
		}
	}
	return content
}

func pemBodyShapeOnLine(raw string, inside [][2]int) bool {
	for _, region := range inside {
		if pemBodyRun.MatchString(raw[region[0]:region[1]]) {
			return true
		}
	}
	return false
}

func appendPEMRange(ranges [][2]int, start, end int) [][2]int {
	if start >= end {
		return ranges
	}
	if len(ranges) > 0 && start <= ranges[len(ranges)-1][1] {
		if end > ranges[len(ranges)-1][1] {
			ranges[len(ranges)-1][1] = end
		}
		return ranges
	}
	return append(ranges, [2]int{start, end})
}
