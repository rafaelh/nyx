package findings

import "strings"

// Class is how a finding type reads in a vulnerability report: its class tag and its CWE.
type Class struct {
	// VulnType is the report's class tag, such as CONFIG or INFODISC.
	VulnType string
	// CWE is the weakness, such as CWE-319, or "" when no CWE fits the type well.
	CWE string
}

// classes gives each category its class, and typeClasses the types that differ from it.
var (
	classes = map[string]Class{
		Takeover:            {"TAKEOVER", "CWE-672"},
		Storage:             {"CONFIG", "CWE-732"},
		StorageUnattributed: {"CONFIG", "CWE-732"},
		SensitivePaths:      {"INFODISC", "CWE-538"},
		Email:               {"CONFIG", "CWE-290"},
		DNS:                 {"CONFIG", ""},
		Ports:               {"CONFIG", "CWE-668"},
		Certificates:        {"CRYPTO", "CWE-295"},
		WebPosture:          {"CONFIG", ""},
		OriginExposure:      {"CONFIG", "CWE-693"},
		EOLSoftware:         {"EOL", "CWE-1104"},
		AbusiveNetwork:      {"REPUTATION", ""},
		ThreatFox:           {"IOC", ""},
		Exposure:            {"CONFIG", "CWE-668"},
		Wildcard:            {"CONFIG", ""},
		SamePage:            {"CONFIG", ""},
		SharedCertificate:   {"CRYPTO", ""},
		CodeSecret:          {"SECRET", "CWE-798"},
	}
	typeClasses = map[[2]string]Class{
		{Storage, "listable"}:               {"INFODISC", "CWE-548"},
		{Storage, "exists"}:                 {"INFODISC", "CWE-200"},
		{StorageUnattributed, "listable"}:   {"INFODISC", "CWE-548"},
		{Email, "mta-sts-missing"}:          {"CONFIG", "CWE-319"},
		{DNS, "dnssec-unsigned"}:            {"CONFIG", "CWE-345"},
		{Certificates, "expired"}:           {"CRYPTO", "CWE-298"},
		{Certificates, "expiring"}:          {"CRYPTO", "CWE-298"},
		{Certificates, "hostname-mismatch"}: {"CRYPTO", "CWE-297"},
		{Certificates, "legacy-tls"}:        {"CRYPTO", "CWE-327"},
		{WebPosture, "missing-hsts"}:        {"CONFIG", "CWE-319"},
		{WebPosture, "insecure-session"}:    {"CONFIG", "CWE-614"},
		{WebPosture, "insecure-cookie"}:     {"CONFIG", "CWE-614"},
		{WebPosture, "directory-listing"}:   {"INFODISC", "CWE-548"},
		{WebPosture, "version-disclosure"}:  {"INFODISC", "CWE-497"},
	}
)

// ClassOf is the report class of a finding of category and typ. For a type that joins several
// with semicolons, it is the class of the first that has one; for an unknown category, CONFIG
// with no CWE.
func ClassOf(category, typ string) Class {
	for t := range strings.SplitSeq(typ, ";") {
		if c, ok := typeClasses[[2]string{category, t}]; ok {
			return c
		}
	}
	if c, ok := classes[category]; ok {
		return c
	}
	return Class{VulnType: "CONFIG"}
}

// Meaning is the severity table's meaning of a finding of category and typ: of the first of
// several joined with semicolons that has one, and of any path for a sensitive path. It is ""
// for an unknown type.
func Meaning(category, typ string) string {
	for t := range strings.SplitSeq(typ, ";") {
		for _, r := range table {
			if r.Category == category && (r.Type == t || category == SensitivePaths) {
				return r.Meaning
			}
		}
	}
	return ""
}
