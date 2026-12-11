package seed

import (
	"context"
	"time"

	"openbao-discovery/internal/bao"
	"openbao-discovery/internal/discovery"
)

// GeneratedPolicyFile is the name of the file in the state directory that
// receives a copy of the generated discovery policy, for inspection.
const GeneratedPolicyFile = "bao-discovery-generated.hcl"

// GenerateDiscoveryPolicy produces the policy for the discovery token in the
// same way an operator does for a real cluster with
// "bao-discovery -generate-policy": it reads the namespace and mount tables
// through the discovery tool's read-only client and derives exact rules for
// every mount. The lab therefore exercises the documented workflow instead
// of a hand-maintained list of mounts.
//
// It returns the policy and the remarks about anything that was left out
// (for example the mounts of a locked namespace).
func GenerateDiscoveryPolicy(addr, token string) (string, []string, error) {
	client, err := bao.New(bao.Config{Address: addr, Token: token, Timeout: 30 * time.Second, MaxList: 10000, UserAgent: "bao-seed"})
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	layout, err := discovery.CollectLayout(ctx, client, "", 10000)
	if err != nil {
		return "", nil, err
	}
	return discovery.GeneratePolicy(layout)
}
