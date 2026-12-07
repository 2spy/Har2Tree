package blocks

import (
	"fmt"
	"strings"

	"github.com/2spy/Har2Tree/internal/correlate"
)

const FormatVersion = "hblocks/1"

// BlockSet is the structured, reusable API workflow decomposition generated from a .htree graph.
type BlockSet struct {
	Version string  `json:"version"`
	Source  string  `json:"source"`
	Blocks  []Block `json:"blocks"`
}

// Block represents a reusable semantic step (e.g. auth.login, catalog.poll, cart.add).
type Block struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Refs        []string          `json:"refs"`
	Inputs      []BlockParam      `json:"inputs,omitempty"`
	Outputs     []BlockOutput     `json:"outputs,omitempty"`
	Generated   []GeneratedField  `json:"generated,omitempty"`
	Opaques     []OpaqueDep       `json:"opaques,omitempty"`
	Success     []string          `json:"success,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
}

type BlockParam struct {
	Name   string `json:"name"`
	Source string `json:"source"` // e.g. "{{IN:email_1}}" or "auth.login.access_token"
}

type BlockOutput struct {
	Name string `json:"name"`
	From string `json:"from"` // e.g. "R1.cookie[sid]" or "R2.json[access_token]"
}

type GeneratedField struct {
	Target    string `json:"target"`    // e.g. "R2.hdr[x-request-id]"
	Generator string `json:"generator"` // e.g. "uuid4", "unix_ms", "unix_s", "iso8601"
}

type OpaqueDep struct {
	Target string `json:"target"` // e.g. "R2.req.client_sig"
	Meta   string `json:"meta"`   // e.g. "len=64,charset=hex,H=3.91"
	Action string `json:"action"` // e.g. "REQUIRES_CLIENT_INSPECTION"
}

type ValidationReport struct {
	Valid         bool     `json:"valid"`
	Errors        []string `json:"errors,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
	CoveredNodes  int      `json:"covered_nodes"`
	TotalNodes    int      `json:"total_nodes"`
	CoverageRatio float64  `json:"coverage_ratio"`
}

// Validate deterministically verifies an LLM-produced BlockSet against a compiled correlate.Tree,
// catching hallucinated node refs, missing input tags, and undeclared opaque client-side fields.
func Validate(tree *correlate.Tree, set *BlockSet) ValidationReport {
	var rep ValidationReport
	rep.TotalNodes = len(tree.Nodes)

	if set == nil {
		rep.Errors = append(rep.Errors, "block set is nil")
		return rep
	}
	if set.Version != "" && set.Version != FormatVersion {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("unexpected version %q (expected %q)", set.Version, FormatVersion))
	}
	if len(set.Blocks) == 0 {
		rep.Errors = append(rep.Errors, "blocks array is empty")
		return rep
	}

	validNodes := make(map[string]*correlate.Node, len(tree.Nodes))
	for _, n := range tree.Nodes {
		validNodes[n.ID] = n
	}

	validInputs := make(map[string]bool, len(tree.Inputs))
	for _, in := range tree.Inputs {
		validInputs[in.Tag] = true
	}

	// Group opaques by node ID (e.g. "R2.req.client_sig" -> node "R2")
	opaquesByNode := make(map[string][]correlate.OpaqueRecord)
	for _, op := range tree.Opaques {
		nodeID, _, ok := strings.Cut(op.Location, ".")
		if ok {
			opaquesByNode[nodeID] = append(opaquesByNode[nodeID], op)
		}
	}

	seenBlockNames := make(map[string]bool)
	covered := make(map[string]bool)

	for i, blk := range set.Blocks {
		prefix := fmt.Sprintf("block[%d](%q)", i, blk.Name)
		if strings.TrimSpace(blk.Name) == "" {
			rep.Errors = append(rep.Errors, fmt.Sprintf("block[%d]: missing name", i))
		} else if seenBlockNames[blk.Name] {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: duplicate block name", prefix))
		} else {
			seenBlockNames[blk.Name] = true
		}

		if len(blk.Refs) == 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: refs cannot be empty", prefix))
			continue
		}

		blockRefSet := make(map[string]bool, len(blk.Refs))
		for _, ref := range blk.Refs {
			if _, ok := validNodes[ref]; !ok {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: hallucinated node ref %q (not in .htree)", prefix, ref))
				continue
			}
			blockRefSet[ref] = true
			covered[ref] = true
		}

		// Validate inputs referencing {{IN:...}}
		for _, in := range blk.Inputs {
			if strings.HasPrefix(in.Source, "{{IN:") && !validInputs[in.Source] {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: input %q references unknown tag %q", prefix, in.Name, in.Source))
			}
		}

		// Validate outputs reference a node belonging to this block
		for _, out := range blk.Outputs {
			nodeID, _, ok := strings.Cut(out.From, ".")
			if !ok || !blockRefSet[nodeID] {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: output %q from %q does not reference a node in block refs %v", prefix, out.Name, out.From, blk.Refs))
			}
		}

		// Validate generated fields target a node in this block
		for _, g := range blk.Generated {
			nodeID, _, ok := strings.Cut(g.Target, ".")
			if !ok || !blockRefSet[nodeID] {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: generated field target %q does not reference a node in block refs %v", prefix, g.Target, blk.Refs))
			}
		}

		// Ensure every opaque field belonging to this block's nodes is explicitly declared
		declaredOpaques := make(map[string]bool, len(blk.Opaques))
		for _, op := range blk.Opaques {
			declaredOpaques[op.Target] = true
		}
		for _, ref := range blk.Refs {
			for _, op := range opaquesByNode[ref] {
				if !declaredOpaques[op.Location] {
					rep.Errors = append(rep.Errors, fmt.Sprintf("%s: undeclared opaque dependency %q (%s) — must be listed under opaques", prefix, op.Location, op.Meta))
				}
			}
		}
	}

	rep.CoveredNodes = len(covered)
	if rep.TotalNodes > 0 {
		rep.CoverageRatio = float64(rep.CoveredNodes) / float64(rep.TotalNodes)
	}
	rep.Valid = len(rep.Errors) == 0
	return rep
}
