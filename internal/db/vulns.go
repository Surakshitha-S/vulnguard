package db

import (
    "database/sql"
    "fmt"

    _ "modernc.org/sqlite"
    "github.com/sirupsen/logrus"
)

var dbConn *sql.DB

func InitDB(path string) error {
    var err error
    dbConn, err = sql.Open("sqlite", path)
    if err != nil {
        return err
    }

    _, err = dbConn.Exec(
        CREATE TABLE IF NOT EXISTS vulns (
            id INTEGER PRIMARY KEY,
            cve TEXT UNIQUE,
            severity TEXT,
            description TEXT,
            package TEXT,
            version TEXT
        )
    )
    if err != nil {
        return err
    }

    // Add sample CVEs (expand with real data)
    samples := []struct {
        cve, sev, desc, pkg, ver string
    }{
        {"CVE-2023-1234", "HIGH", "Buffer overflow in OpenSSL", "openssl", "1.1.1"},
        {"CVE-2024-5678", "MEDIUM", "Deprecated package", "curl", "7.68.0"},
        {"CVE-2022-9999", "LOW", "Info leak", "bash", "5.0"},
    }
    for _, s := range samples {
        if err := AddVuln(s.cve, s.sev, s.desc, s.pkg, s.ver); err != nil {
            logrus.Warnf("Sample add error: %v", err)
        }
    }

    logrus.Info("DB initialized")
    return nil
}

func AddVuln(cve, sev, desc, pkg, ver string) error {
    _, err := dbConn.Exec("INSERT OR IGNORE INTO vulns (cve, severity, description, package, version) VALUES (?, ?, ?, ?, ?)", cve, sev, desc, pkg, ver)
    return err
}

func QueryVulnsByPackage(pkg, ver string) ([]string, error) {
    rows, err := dbConn.Query("SELECT cve FROM vulns WHERE package = ? AND version LIKE ?", pkg, "%"+ver+"%")
    if err != nil {
        return nil, err
    }
    defer rows.Close()

    var cves []string
    for rows.Next() {
        var cve string
        if err := rows.Scan(&cve); err != nil {
            return nil, err
        }
        cves = append(cves, cve)
    }
    return cves, nil
}
