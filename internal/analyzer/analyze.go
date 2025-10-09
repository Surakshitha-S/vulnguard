package analyzer

import (
    "fmt"
    "os/exec"
    "path/filepath"
    "strings"

    "github.com/Surakshitha-S/vulnguard/internal/db"
    "github.com/sirupsen/logrus"
)

// Analyze scans image dir for vulns (OS pkgs, binaries)
func Analyze(imagePath string) ([]string, error) {
    logrus.Info("Analyzing image at: ", imagePath)

    var vulns []string

    // Stub: Simulate package list (real: Use anchore/el2v or syft)
    packages := map[string]string{
        "openssl": "1.1.1",
        "curl":    "7.68.0",
        "bash":    "5.0",
    }

    for pkg, ver := range packages {
        cves, err := db.QueryVulnsByPackage(pkg, ver)
        if err != nil {
            logrus.Warnf("Query error for %s: %v", pkg, err)
            continue
        }
        for _, cve := range cves {
            vulns = append(vulns, fmt.Sprintf("%s in %s@%s", cve, pkg, ver))
        }
    }

    // Binary scan stub (real: Walk layers, check hashes)
    if err := scanBinaries(imagePath, &vulns); err != nil {
        logrus.Warnf("Binary scan error: %v", err)
    }

    logrus.Infof("Found %d vulns", len(vulns))
    return vulns, nil
}

func scanBinaries(dir string, vulns *[]string) error {
    // Stub: Run 'find' or walk for binaries
    cmd := exec.Command("cmd", "/c", "dir /s /b "+filepath.Join(dir, "usr/bin"))
    output, err := cmd.Output()
    if err != nil {
        return err
    }
    binaries := strings.Split(string(output), "\n")
    for _, bin := range binaries {
        if strings.Contains(bin, "vuln-binary") { // Simulate
            *vulns = append(*vulns, "Vulnerable binary detected")
        }
    }
    return nil
}
