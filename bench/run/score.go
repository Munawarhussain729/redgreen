package main

import (
	"encoding/json"
	"os"
)

func loadFindings(path string) ([]Finding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep SARIFReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, err
	}
	out := []Finding{}
	for _, run := range rep.Runs {
		tool := run.Tool.Driver.Name
		for _, r := range run.Results {
			f := Finding{
				Tool:    tool,
				RuleID:  r.RuleID,
				Message: r.Message.Text,
			}
			if len(r.Locations) > 0 {
				pl := r.Locations[0].PhysicalLocation
				f.Location.Path = pl.ArtifactLocation.URI
				if pl.Region != nil {
					f.Location.StartLine = pl.Region.StartLine
					f.Location.EndLine = pl.Region.EndLine
				}
			}
			if len(r.Properties) > 0 {
				f.Properties = map[string]string{}
				for k, v := range r.Properties {
					if s, ok := v.(string); ok {
						f.Properties[k] = s
					}
				}
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func loadProofs(path string) ([]ProofRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc ProofsDoc
	if err := json.Unmarshal(b, &doc); err == nil && doc.Results != nil {
		normalizeProofs(doc.Results)
		return doc.Results, nil
	}
	var results []ProofResult
	if err := json.Unmarshal(b, &results); err != nil {
		return nil, err
	}
	out := make([]ProofRecord, 0, len(results))
	for _, r := range results {
		out = append(out, ProofRecord{Result: r})
	}
	normalizeProofs(out)
	return out, nil
}

func normalizeProofs(recs []ProofRecord) {
	for i := range recs {
		if recs[i].Result.FindingID == "" {
			recs[i].Result.FindingID = recs[i].Finding.ID
		}
		if recs[i].Finding.ID == "" {
			recs[i].Finding.ID = recs[i].Result.FindingID
		}
	}
}

func loadStatus(path string) ([]StatusEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var entries []StatusEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}
