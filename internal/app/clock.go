package app

import (
	"fmt"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
)

func runTime() (time.Time, error) {
	epoch, err := cdx.SourceDateEpochFromEnv()
	if err != nil {
		return time.Time{}, err
	}
	if epoch != nil {
		timestamp := time.Unix(*epoch, 0).UTC()
		if timestamp.Year() > 9999 {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH is outside the RFC 3339 supported range")
		}
		return timestamp, nil
	}
	return time.Now().UTC(), nil
}
