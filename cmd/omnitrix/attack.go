package main

import (
	_ "embed"
	"encoding/json"
)

//go:embed attack-techniques.json
var attackCatalogJSON []byte

type attackTactic struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type attackTechnique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

type attackMatrix struct {
	Tactics    []attackTactic    `json:"tactics"`
	Techniques []attackTechnique `json:"techniques"`
}

var enterpriseAttack, attackCatalog = func() (attackMatrix, map[string]string) {
	var matrix attackMatrix
	if err := json.Unmarshal(attackCatalogJSON, &matrix); err != nil {
		panic(err)
	}
	names := make(map[string]string, len(matrix.Techniques))
	for _, technique := range matrix.Techniques {
		names[technique.ID] = technique.Name
	}
	return matrix, names
}()

const maxAttackTechniques = 16

func validAttackTechniques(ids []string) bool {
	if len(ids) > maxAttackTechniques {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if attackCatalog[id] == "" || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
