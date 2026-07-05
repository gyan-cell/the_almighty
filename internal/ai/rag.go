package ai

import (
	"sort"
	"strings"
)

// Document represents a searchable snippet of text.
type Document struct {
	ID      string
	Content string
	Source  string
}

// ScoredDocument is a search result.
type ScoredDocument struct {
	Document
	Score float64
}

// Retrieve uses a simplistic term-frequency inverse-document-frequency (TF-IDF)
// style scoring to rank documents based on the query.
func Retrieve(query string, docs []Document, topK int) []ScoredDocument {
	if len(docs) == 0 {
		return nil
	}

	terms := tokenize(query)
	if len(terms) == 0 {
		if len(docs) > topK {
			docs = docs[:topK]
		}
		var scored []ScoredDocument
		for _, doc := range docs {
			scored = append(scored, ScoredDocument{Document: doc, Score: 1.0})
		}
		return scored
	}

	// Calculate Document Frequencies (DF)
	df := make(map[string]int)
	docTerms := make([][]string, len(docs))
	for i, doc := range docs {
		dt := tokenize(doc.Content + " " + doc.Source)
		docTerms[i] = dt
		uniqueDt := unique(dt)
		for _, t := range uniqueDt {
			df[t]++
		}
	}

	totalDocs := float64(len(docs))
	var scored []ScoredDocument

	for i, doc := range docs {
		dt := docTerms[i]
		score := 0.0
		for _, term := range terms {
			// Term Frequency in this doc
			tf := 0.0
			for _, t := range dt {
				if t == term {
					tf++
				}
			}
			if tf > 0 {
				// Inverse Document Frequency
				idf := totalDocs / float64(df[term])
				score += tf * idf
			}
		}

		if score > 0 {
			scored = append(scored, ScoredDocument{Document: doc, Score: score})
		}
	}

	// Sort by score descending
	sort.Slice(scored, func(i, j int) bool {
		return scored[i].Score > scored[j].Score
	})

	if len(scored) > topK {
		scored = scored[:topK]
	}

	return scored
}

func tokenize(s string) []string {
	f := strings.Fields(strings.ToLower(s))
	var res []string
	for _, w := range f {
		// strip basic punctuation
		w = strings.Trim(w, ".,!?:;\"'()[]{}<>=")
		if len(w) > 2 {
			res = append(res, w)
		}
	}
	return res
}

func unique(s []string) []string {
	keys := make(map[string]bool)
	var list []string
	for _, entry := range s {
		if _, value := keys[entry]; !value {
			keys[entry] = true
			list = append(list, entry)
		}
	}
	return list
}
