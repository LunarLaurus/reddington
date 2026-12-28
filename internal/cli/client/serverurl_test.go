package client

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A repository config with no server.url and no --server or REDDINGTON_SERVER stops with an error that names both.
func TestRunWithoutAServerURLNamesTheOverrides(t *testing.T) {
	testEnv(t)
	data := bytes.Replace(testConfigWithPublicKey(testPinnedPublicKeyB64),
		[]byte("url = \"https://coordinator.example\"\n"), nil, 1)
	repo := "https://github.com/owner/project"
	a := &app{
		App:             "reddington-client-no-server-url",
		RepoFetcher:     &fakeRepoFetcher{responses: map[string][]byte{repo: data}},
		ManifestFetcher: &fakeManifestFetcher{},
		LocalConfig:     &localConfig{Repo: repo},
	}
	err := a.Run(context.Background(), []string{"--once"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--server") || !strings.Contains(err.Error(), "REDDINGTON_SERVER") {
		t.Fatalf("want an error that names --server and REDDINGTON_SERVER, got %v", err)
	}
}
