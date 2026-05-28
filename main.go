package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type Vulnerability struct {
	Package   string `json:"package"`
	Version   string `json:"version"`
	Severity  string `json:"severity"`
	CVE       string `json:"cve"`
	Desc      string `json:"desc"`
}

type VulnDB struct {
	Vulns []Vulnerability `json:"vulns"`
}

type PackageJSON struct {
	Dependencies map[string]string `json:"dependencies"`
}

const (
	vulnDBFile = "vuln_db.json"
)

var validSeverities = map[string]bool{
	"critical": true,
	"high":     true,
	"medium":   true,
	"low":      true,
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "add-vuln":
		handleAddVuln(os.Args[2:])
	case "check":
		handleCheck(os.Args[2:])
	case "list-vulns":
		handleListVulns(os.Args[2:])
	case "stats":
		handleStats()
	default:
		fmt.Printf("Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage:")
	fmt.Println("  go run main.go add-vuln --package <pkg> --version <ver> --severity <sev> --cve <cve> --desc <desc>")
	fmt.Println("  go run main.go check --deps-file <file>")
	fmt.Println("  go run main.go list-vulns --severity <sev>")
	fmt.Println("  go run main.go stats")
	fmt.Println("\nValid severities: critical, high, medium, low")
}

func handleAddVuln(args []string) {
	fs := flag.NewFlagSet("add-vuln", flag.ExitOnError)
	pkg := fs.String("package", "", "Package name")
	version := fs.String("version", "", "Version constraint (e.g., <=4.17.20)")
	severityPtr := fs.String("severity", "", "Severity: critical/high/medium/low")
	cve := fs.String("cve", "", "CVE ID")
	desc := fs.String("desc", "", "Description")
	fs.Parse(args)

	severity := strings.ToLower(*severityPtr)

	if *pkg == "" || *version == "" || severity == "" || *cve == "" || *desc == "" {
		fmt.Println("Error: all flags are required")
		fs.Usage()
		os.Exit(1)
	}

	if !validSeverities[severity] {
		fmt.Printf("Error: invalid severity '%s'. Valid values: critical, high, medium, low\n", severity)
		os.Exit(1)
	}

	if _, err := parseVersionConstraint(*version); err != nil {
		fmt.Printf("Error: invalid version constraint '%s': %v\n", *version, err)
		os.Exit(1)
	}

	vuln := Vulnerability{
		Package:  *pkg,
		Version:  *version,
		Severity: severity,
		CVE:      *cve,
		Desc:     *desc,
	}

	db, err := loadVulnDB()
	if err != nil {
		db = &VulnDB{Vulns: []Vulnerability{}}
	}

	db.Vulns = append(db.Vulns, vuln)

	if err := saveVulnDB(db); err != nil {
		fmt.Printf("Error saving vulnerability database: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Added vulnerability for %s@%s (severity: %s, CVE: %s)\n", *pkg, *version, severity, *cve)
}

func handleCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	depsFile := fs.String("deps-file", "", "Path to package.json")
	fs.Parse(args)

	if *depsFile == "" {
		fmt.Println("Error: --deps-file is required")
		fs.Usage()
		os.Exit(1)
	}

	data, err := os.ReadFile(*depsFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("文件不存在: %s\n", *depsFile)
		} else {
			fmt.Printf("Error reading %s: %v\n", *depsFile, err)
		}
		os.Exit(1)
	}

	var pkgJSON PackageJSON
	if err := json.Unmarshal(data, &pkgJSON); err != nil {
		fmt.Printf("JSON格式错误: %s\n", *depsFile)
		os.Exit(1)
	}

	db, err := loadVulnDB()
	if err != nil {
		fmt.Println("No vulnerability database found. Add some vulnerabilities first.")
		os.Exit(0)
	}

	found := false
	for depName, depVersion := range pkgJSON.Dependencies {
		cleanVersion := strings.TrimPrefix(depVersion, "^")
		cleanVersion = strings.TrimPrefix(cleanVersion, "~")
		cleanVersion = strings.TrimPrefix(cleanVersion, ">=")
		cleanVersion = strings.TrimPrefix(cleanVersion, ">")
		cleanVersion = strings.TrimPrefix(cleanVersion, "=")
		cleanVersion = strings.Split(cleanVersion, " ")[0]
		cleanVersion = strings.Split(cleanVersion, "-")[0]

		for _, vuln := range db.Vulns {
			if vuln.Package == depName {
				constraint, err := parseVersionConstraint(vuln.Version)
				if err != nil {
					continue
				}
				if matchesConstraint(cleanVersion, constraint) {
					found = true
					fmt.Printf("VULNERABLE: %s@%s\n", depName, depVersion)
					fmt.Printf("  CVE: %s\n", vuln.CVE)
					fmt.Printf("  Severity: %s\n", vuln.Severity)
					fmt.Printf("  Constraint: %s\n", vuln.Version)
					fmt.Printf("  Description: %s\n\n", vuln.Desc)
				}
			}
		}
	}

	if !found {
		fmt.Println("No vulnerable dependencies found.")
	}
}

func handleListVulns(args []string) {
	fs := flag.NewFlagSet("list-vulns", flag.ExitOnError)
	severity := fs.String("severity", "", "Severity: critical/high/medium/low")
	fs.Parse(args)

	severityLower := strings.ToLower(*severity)

	if *severity == "" {
		fmt.Println("Error: --severity is required")
		fs.Usage()
		os.Exit(1)
	}

	if !validSeverities[severityLower] {
		fmt.Printf("Error: invalid severity '%s'. Valid values: critical, high, medium, low\n", *severity)
		os.Exit(1)
	}

	db, err := loadVulnDB()
	if err != nil {
		fmt.Println("No vulnerability database found.")
		os.Exit(0)
	}

	var filtered []Vulnerability
	for _, vuln := range db.Vulns {
		if vuln.Severity == severityLower {
			filtered = append(filtered, vuln)
		}
	}

	if len(filtered) == 0 {
		fmt.Printf("No %s severity vulnerabilities found.\n", severityLower)
		return
	}

	fmt.Printf("%s severity vulnerabilities (%d):\n\n", severityLower, len(filtered))
	for i, vuln := range filtered {
		fmt.Printf("%d. %s@%s\n", i+1, vuln.Package, vuln.Version)
		fmt.Printf("   CVE: %s\n", vuln.CVE)
		fmt.Printf("   Description: %s\n\n", vuln.Desc)
	}
}

func handleStats() {
	db, err := loadVulnDB()
	if err != nil {
		fmt.Println("No vulnerability database found.")
		os.Exit(0)
	}

	stats := make(map[string]int)
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		stats[sev] = 0
	}

	for _, vuln := range db.Vulns {
		stats[vuln.Severity]++
	}

	fmt.Println("Vulnerability Statistics:")
	fmt.Println("------------------------")
	total := 0
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		fmt.Printf("%-8s: %d\n", sev, stats[sev])
		total += stats[sev]
	}
	fmt.Println("------------------------")
	fmt.Printf("%-8s: %d\n", "total", total)
}

type VersionConstraint struct {
	Op       string
	Version  []int
	Original string
}

func parseVersionConstraint(s string) (VersionConstraint, error) {
	s = strings.TrimSpace(s)
	vc := VersionConstraint{Original: s}

	if strings.HasPrefix(s, "<=") {
		vc.Op = "<="
		s = strings.TrimPrefix(s, "<=")
	} else if strings.HasPrefix(s, ">=") {
		vc.Op = ">="
		s = strings.TrimPrefix(s, ">=")
	} else if strings.HasPrefix(s, "<") {
		vc.Op = "<"
		s = strings.TrimPrefix(s, "<")
	} else if strings.HasPrefix(s, ">") {
		vc.Op = ">"
		s = strings.TrimPrefix(s, ">")
	} else if strings.HasPrefix(s, "=") {
		vc.Op = "="
		s = strings.TrimPrefix(s, "=")
	} else {
		vc.Op = "="
	}

	s = strings.TrimSpace(s)
	parts := strings.Split(s, ".")
	vc.Version = make([]int, len(parts))
	for i, part := range parts {
		numStr := part
		if idx := strings.IndexAny(numStr, "-+"); idx != -1 {
			numStr = numStr[:idx]
		}
		num, err := strconv.Atoi(numStr)
		if err != nil {
			return vc, fmt.Errorf("invalid version component: %s", part)
		}
		vc.Version[i] = num
	}

	return vc, nil
}

func parseVersion(s string) []int {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, ".")
	result := make([]int, len(parts))
	for i, part := range parts {
		numStr := part
		if idx := strings.IndexAny(numStr, "-+"); idx != -1 {
			numStr = numStr[:idx]
		}
		num, err := strconv.Atoi(numStr)
		if err != nil {
			result[i] = 0
		} else {
			result[i] = num
		}
	}
	return result
}

func compareVersions(a, b []int) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	ap := make([]int, maxLen)
	copy(ap, a)
	bp := make([]int, maxLen)
	copy(bp, b)

	for i := 0; i < maxLen; i++ {
		if ap[i] < bp[i] {
			return -1
		}
		if ap[i] > bp[i] {
			return 1
		}
	}
	return 0
}

func matchesConstraint(version string, constraint VersionConstraint) bool {
	ver := parseVersion(version)
	cmp := compareVersions(ver, constraint.Version)

	switch constraint.Op {
	case "<=":
		return cmp <= 0
	case ">=":
		return cmp >= 0
	case "<":
		return cmp < 0
	case ">":
		return cmp > 0
	case "=":
		return cmp == 0
	default:
		return cmp == 0
	}
}

func loadVulnDB() (*VulnDB, error) {
	data, err := os.ReadFile(vulnDBFile)
	if err != nil {
		return nil, err
	}

	var db VulnDB
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, err
	}

	sort.Slice(db.Vulns, func(i, j int) bool {
		sevOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
		if sevOrder[db.Vulns[i].Severity] != sevOrder[db.Vulns[j].Severity] {
			return sevOrder[db.Vulns[i].Severity] < sevOrder[db.Vulns[j].Severity]
		}
		return db.Vulns[i].Package < db.Vulns[j].Package
	})

	return &db, nil
}

func saveVulnDB(db *VulnDB) error {
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(vulnDBFile, data, 0644)
}
