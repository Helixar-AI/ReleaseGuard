package app

import (
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
)

func runTime() (time.Time, error) {
	epoch, err := cdx.SourceDateEpochFromEnv()
	if err != nil {
		return time.Time{}, err
	}
	if epoch != nil {
		return time.Unix(*epoch, 0).UTC(), nil
	}
	return time.Now().UTC(), nil
}
