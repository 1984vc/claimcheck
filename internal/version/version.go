// Build-time version metadata. Release builds inject real values with:
//
//   go build -ldflags "-X claimcheck/internal/version.Version=0.1.0 \
//     -X claimcheck/internal/version.Commit=<sha> \
//     -X claimcheck/internal/version.BuildDate=<rfc3339>"
package version

import "fmt"

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Display returns the human-readable CLI version line.
func Display() string {
	return fmt.Sprintf("claimcheck %s (commit %s, built %s)", Version, Commit, BuildDate)
}
