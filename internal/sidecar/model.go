package sidecar

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
)

// Model scores items. Predict must score each item on its own (the result may not depend on which
// other items share the batch): the server relies on it to batch freely.
type Model interface {
	Predict(items [][]byte, out []float32)
	// Card describes the model: name, version, whether it is experimental, and a hash of its artifact.
	Card() Card
}

// Card is the machine-readable model card (the prose card lives in models/<name>/MODEL_CARD.md).
type Card struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Experimental bool   `json:"experimental"`
	ArtifactHash string `json:"artifact_hash,omitempty"`
}

// Linear is a hashed character n-gram logistic classifier: cheap, auditable, and trainable with the
// standard library (models/train_linear.py). Feature i is the count of n-grams hashing to bucket i,
// divided by the item length.
type Linear struct {
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Buckets  int       `json:"buckets"`
	Ngrams   []int     `json:"ngrams"`
	Bias     float64   `json:"bias"`
	Weights  []float64 `json:"weights"`
	Artifact string    `json:"artifact_hash"`
}

// LoadLinear reads and validates a weights file.
func LoadLinear(path string) (*Linear, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	var m Linear
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if m.Buckets < 16 || m.Buckets > 1<<20 || len(m.Weights) != m.Buckets || len(m.Ngrams) == 0 || len(m.Ngrams) > 4 {
		return nil, fmt.Errorf("%s: inconsistent model (buckets=%d weights=%d ngrams=%v)", path, m.Buckets, len(m.Weights), m.Ngrams)
	}
	for _, n := range m.Ngrams {
		if n < 1 || n > 6 {
			return nil, fmt.Errorf("%s: ngram size %d out of range", path, n)
		}
	}
	for _, w := range m.Weights {
		if math.IsNaN(w) || math.IsInf(w, 0) {
			return nil, fmt.Errorf("%s: non-finite weight", path)
		}
	}
	return &m, nil
}

// Card implements Model.
func (m *Linear) Card() Card {
	return Card{Name: m.Name, Version: m.Version, ArtifactHash: m.Artifact}
}

// hashGram is FNV-1a over the bytes; the training script uses the same function.
func hashGram(g []byte) uint32 {
	h := uint32(2166136261)
	for _, c := range g {
		h ^= uint32(c)
		h *= 16777619
	}
	return h
}

// Predict implements Model.
func (m *Linear) Predict(items [][]byte, out []float32) {
	for i, it := range items {
		z := m.Bias
		if len(it) > 0 {
			inv := 1 / float64(len(it))
			for _, n := range m.Ngrams {
				for j := 0; j+n <= len(it); j++ {
					z += m.Weights[hashGram(it[j:j+n])%uint32(m.Buckets)] * inv
				}
			}
		}
		out[i] = float32(1 / (1 + math.Exp(-z)))
	}
}

// SecretHeuristic scores "secret vs benign high-entropy token" without a trained model: entropy,
// length and character-class mix. It is the stand-in until models/secret.json is trained, and says so.
type SecretHeuristic struct{}

// Card implements Model.
func (SecretHeuristic) Card() Card {
	return Card{Name: "S3-SECRET", Version: "heuristic-1", Experimental: true}
}

// Predict implements Model.
func (SecretHeuristic) Predict(items [][]byte, out []float32) {
	for i, it := range items {
		it = Token(it)
		var cnt [256]int
		var up, lo, dg, sy int
		for _, c := range it {
			cnt[c]++
			switch {
			case c >= 'A' && c <= 'Z':
				up++
			case c >= 'a' && c <= 'z':
				lo++
			case c >= '0' && c <= '9':
				dg++
			default:
				sy++
			}
		}
		h := 0.0
		for _, k := range cnt {
			if k > 0 {
				p := float64(k) / float64(len(it))
				h -= p * math.Log2(p)
			}
		}
		classes := 0
		for _, n := range []int{up, lo, dg, sy} {
			if n > 0 {
				classes++
			}
		}
		z := (h-3.5)*1.5 + float64(classes-2)*0.8 + (math.Min(float64(len(it)), 40)-16)/12
		if len(it) < 8 {
			z -= 3
		}
		out[i] = float32(1 / (1 + math.Exp(-z)))
	}
}

// ItemSep separates the left context, the token and the right context in a classifier item:
// left 0x1f token 0x1f right. An item without separators is all token.
const ItemSep = 0x1f

// Item builds a classifier item from a token and the text around it.
func Item(left, tok, right []byte) []byte {
	if len(left) > 96 {
		left = left[len(left)-96:]
	}
	if len(right) > 32 {
		right = right[:32]
	}
	if len(tok) > 512 {
		tok = tok[:512]
	}
	b := make([]byte, 0, len(left)+len(tok)+len(right)+2)
	b = append(b, left...)
	b = append(b, ItemSep)
	b = append(b, tok...)
	b = append(b, ItemSep)
	return append(b, right...)
}

// Token returns the token part of an item.
func Token(it []byte) []byte {
	first := -1
	for i, c := range it {
		if c == ItemSep {
			if first < 0 {
				first = i
			} else {
				return it[first+1 : i]
			}
		}
	}
	return it
}
