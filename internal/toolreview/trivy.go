package toolreview

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

func (r *Report) trivy(ctx context.Context, data []byte, inventory *patchInventory) error {
	var report struct {
		SchemaVersion                         int
		ArtifactName, ArtifactType, CreatedAt string
		Results                               json.RawMessage
	}
	if json.Unmarshal(data, &report) != nil || report.SchemaVersion != 2 || (len(report.Results) == 0 && report.ArtifactName == "" && report.ArtifactType == "") {
		return errFormat
	}
	if inventory != nil {
		inventory.artifact, inventory.artifactType, inventory.created = report.ArtifactName, report.ArtifactType, report.CreatedAt
	}
	var targets, other int
	if len(report.Results) > 0 {
		err := array(ctx, report.Results, func(i int, obj json.RawMessage) error {
			var t struct {
				Target, Class, Type       string
				Vulnerabilities, Packages json.RawMessage
			}
			if json.Unmarshal(obj, &t) != nil || strings.TrimSpace(t.Target) == "" {
				return errFormat
			}
			switch t.Class {
			case "os-pkgs", "lang-pkgs":
				targets++
			default:
				if len(t.Vulnerabilities) == 0 {
					other++
					return nil
				}
				targets++
			}
			if inventory != nil {
				if err := inventory.readPackages(ctx, patchScope{t.Target, t.Class, t.Type}, i, t.Packages); err != nil {
					return err
				}
			}
			if len(t.Vulnerabilities) == 0 {
				return nil
			}
			return array(ctx, t.Vulnerabilities, func(j int, raw json.RawMessage) error {
				var v struct {
					VulnerabilityID, PkgName, PkgPath, InstalledVersion, FixedVersion, Severity string
					PkgIdentifier                                                               struct{ PURL string }
				}
				if json.Unmarshal(raw, &v) != nil || strings.TrimSpace(v.VulnerabilityID) == "" || strings.TrimSpace(v.PkgName) == "" {
					return errFormat
				}
				level := strings.ToLower(v.Severity)
				switch level {
				case "low", "medium", "high", "critical":
				case "unknown", "":
					level = "informational"
				default:
					return errFormat
				}
				var arch string
				if inventory != nil && v.PkgIdentifier.PURL != "" {
					id, err := url.Parse(v.PkgIdentifier.PURL)
					if err != nil || id.Scheme != "pkg" {
						return errFormat
					}
					params, err := url.ParseQuery(id.RawQuery)
					if err != nil || len(params["arch"]) > 1 {
						return errFormat
					}
					arch = params.Get("arch")
				}
				return r.add(Row{Ref: fmt.Sprintf("$.Results[%d].Vulnerabilities[%d]", i, j), Level: level, Title: "Trivy reported a vulnerable package", Fields: map[string]string{
					"vulnerability_id": v.VulnerabilityID, "package": v.PkgName, "package_path": v.PkgPath, "package_arch": arch, "installed_version": v.InstalledVersion, "fixed_version": v.FixedVersion, "scanner_severity": v.Severity, "target": t.Target, "package_class": t.Class, "package_type": t.Type,
				}})
			})
		})
		if err != nil {
			return err
		}
	}
	r.Partial = targets == 0 || other > 0
	r.Summary = fmt.Sprintf("%d package vulnerability findings across %d package results. %d other result sections excluded.", len(r.Rows), targets, other)
	return nil
}
