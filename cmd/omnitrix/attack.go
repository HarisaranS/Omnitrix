package main

import (
	_ "embed"
	"encoding/json"
)

//go:embed attack-techniques.json
var attackCatalogJSON []byte

var attackCatalog = func() map[string]string {
	var techniques map[string]string
	if err := json.Unmarshal(attackCatalogJSON, &techniques); err != nil {
		panic(err)
	}
	return techniques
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
