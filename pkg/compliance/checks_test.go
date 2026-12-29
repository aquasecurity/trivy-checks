package compliance

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/aquasecurity/trivy-checks/pkg/rego/metadata"
)

// A control must not use a missing or deprecated check.
// Trivy does not run such a check, so the report always shows a false PASS.
func TestSpecsUseActiveChecks(t *testing.T) {
	checksMeta, err := metadata.LoadDefaultChecksMetadata()
	require.NoError(t, err)

	active := make(map[string]bool)
	for _, meta := range checksMeta {
		if !meta.Deprecated() {
			active[meta.ID()] = true
		}
	}

	require.NotEmpty(t, complianceSpecMap)

	for name, content := range complianceSpecMap {
		t.Run(name, func(t *testing.T) {
			var file struct {
				Spec struct {
					Controls []struct {
						ID     string `yaml:"id"`
						Checks []struct {
							ID string `yaml:"id"`
						} `yaml:"checks"`
					} `yaml:"controls"`
				} `yaml:"spec"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(content), &file))
			require.NotEmpty(t, file.Spec.Controls)

			for _, control := range file.Spec.Controls {
				for _, check := range control.Checks {
					// These IDs select vulnerabilities and secrets by severity.
					if strings.HasPrefix(check.ID, "VULN-") || strings.HasPrefix(check.ID, "SECRET-") {
						continue
					}
					assert.Truef(t, active[check.ID], "control %s uses check %s, which is missing or deprecated", control.ID, check.ID)
				}
			}
		})
	}
}
