package blocks_test

import (
	"testing"

	"github.com/2spy/Har2Tree/internal/blocks"
	"github.com/2spy/Har2Tree/internal/correlate"
)

func sampleTree() *correlate.Tree {
	return &correlate.Tree{
		SourceFile: "demo.har",
		Inputs: []*correlate.InputRecord{
			{Tag: "{{IN:email_1}}", Type: "email", SeenIn: []string{"R2.req.email"}},
		},
		Opaques: []correlate.OpaqueRecord{
			{Location: "R2.req.client_sig", Meta: "len=64,charset=hex,H=3.95"},
		},
		Nodes: []*correlate.Node{
			{ID: "R1"},
			{ID: "R2"},
		},
	}
}

func TestValidateBlocksPasses(t *testing.T) {
	tree := sampleTree()
	set := &blocks.BlockSet{
		Version: blocks.FormatVersion,
		Source:  "demo.har",
		Blocks: []blocks.Block{
			{
				Name:        "auth.login",
				Description: "Initialize session and authenticate",
				Refs:        []string{"R1", "R2"},
				Inputs:      []blocks.BlockParam{{Name: "email", Source: "{{IN:email_1}}"}},
				Outputs:     []blocks.BlockOutput{{Name: "sid", From: "R1.cookie[sid]"}},
				Opaques:     []blocks.OpaqueDep{{Target: "R2.req.client_sig", Meta: "len=64,charset=hex,H=3.95", Action: "REQUIRES_CLIENT_INSPECTION"}},
			},
		},
	}

	rep := blocks.Validate(tree, set)
	if !rep.Valid {
		t.Fatalf("expected valid report, got errors: %v", rep.Errors)
	}
	if rep.CoveredNodes != 2 || rep.TotalNodes != 2 {
		t.Fatalf("unexpected coverage: %+v", rep)
	}
}

func TestValidateBlocksCatchesHallucinations(t *testing.T) {
	tree := sampleTree()
	set := &blocks.BlockSet{
		Version: blocks.FormatVersion,
		Blocks: []blocks.Block{
			{
				Name:    "auth.login",
				Refs:    []string{"R1", "R2", "R99"}, // R99 does not exist
				Inputs:  []blocks.BlockParam{{Name: "pw", Source: "{{IN:fake_99}}"}},
				Outputs: []blocks.BlockOutput{{Name: "bad", From: "R5.json[tok]"}},
				// Missing R2.req.client_sig opaque declaration!
			},
		},
	}

	rep := blocks.Validate(tree, set)
	if rep.Valid {
		t.Fatalf("expected invalid report, got valid")
	}
	if len(rep.Errors) < 4 {
		t.Fatalf("expected at least 4 distinct validation errors, got %d: %v", len(rep.Errors), rep.Errors)
	}
}
