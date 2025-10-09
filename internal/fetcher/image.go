package fetcher

import (
    "context"
    "fmt"
    "io"
    "os"
    "path/filepath"

    "github.com/containers/image/v5/copy"
    "github.com/containers/image/v5/docker/reference"
    "github.com/containers/image/v5/docker/reference/types"
    "github.com/containers/image/v5/oci/archive"
    "github.com/containers/image/v5/types"
    "github.com/opencontainers/go-digest"
    "github.com/sirupsen/logrus"
)

// FetchImage pulls an image and extracts layers to a temp dir
func FetchImage(imageName string) (string, error) {
    logrus.Info("Fetching image: ", imageName)

    // Parse image ref
    named, err := reference.ParseNormalizedNamed(imageName)
    if err != nil {
        return "", fmt.Errorf("invalid image name: %w", err)
    }
    ref, ok := named.(types.ImageReference)
    if !ok {
        return "", fmt.Errorf("failed to parse image reference")
    }

    // Temp dir for extraction
    tempDir := filepath.Join(os.TempDir(), "vulnguard-"+imageName)
    if err := os.MkdirAll(tempDir, 0755); err != nil {
        return "", err
    }

    // Source: Docker daemon
    srcRef, err := ref.NewImage(context.Background(), "docker-daemon:"+imageName)
    if err != nil {
        return "", fmt.Errorf("failed to get source ref: %w", err)
    }
    defer srcRef.Close()

    // Destination: OCI archive (tar)
    destRef, err := archive.NewArchiveReference(tempDir)
    if err != nil {
        return "", fmt.Errorf("failed to create dest ref: %w", err)
    }

    // Copy image
    policy := &types.SystemContext{}
    if err := copy.Image(context.Background(), policy, destRef, srcRef, &copy.Options{}); err != nil {
        return "", fmt.Errorf("failed to copy image: %w", err)
    }

    logrus.Info("Image fetched to: ", tempDir)
    return tempDir, nil
}

// GetLayers returns image layer digests
func GetLayers(imagePath string) ([]string, error) {
    // Stub: In real, parse index.json for layers
    return []string{"layer1", "layer2"}, nil
}
