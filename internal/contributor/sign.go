package contributor

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"reddington/internal/protocol"
)

// SignRequest signs the canonical JSON of a lease or giveup request, which still has an empty Signature, with the contributor
// key. The server verifies the same canonical form.
func SignRequest(key ed25519.PrivateKey, request any) ([]byte, error) {
	payload, err := protocol.CanonicalJSON(request)
	if err != nil {
		return nil, fmt.Errorf("contributor: canonicalise request: %w", err)
	}
	return ed25519.Sign(key, payload), nil
}

// RequiredFrom reads the server's project directory (GET /projects) and reports whether the project generation wants requests
// signed by a connected contributor.
func RequiredFrom(projectsJSON []byte, project, hash string) (bool, error) {
	var projects []struct {
		ProjectID              string `json:"project_id"`
		ConfigHash             string `json:"config_hash"`
		RequireContributorKeys bool   `json:"require_contributor_keys"`
	}
	if err := json.Unmarshal(projectsJSON, &projects); err != nil {
		return false, errors.New("contributor: bad project directory")
	}
	for _, p := range projects {
		if p.ProjectID == project && p.ConfigHash == hash {
			return p.RequireContributorKeys, nil
		}
	}
	return false, nil
}
