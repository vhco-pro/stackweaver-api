// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// A move and an import change the state without an action of their own, so the projection names them. String
// keys and import IDs can hold values and stay hidden.
func TestProjectPlanStructureNamesMovesAndImports(t *testing.T) {
	var plan models.PlanOutput
	if err := json.Unmarshal([]byte(`{"resource_changes":[
		{"address":"terraform_data.new","previous_address":"terraform_data.old[\"canary\"]","name":"new","type":"terraform_data","mode":"managed","change":{"actions":["no-op"]}},
		{"address":"terraform_data.adopted","name":"adopted","type":"terraform_data","mode":"managed","change":{"actions":["no-op"],"importing":{"id":"canary"}}},
		{"address":"terraform_data.same","name":"same","type":"terraform_data","mode":"managed","change":{"actions":["no-op"]}}
	]}`), &plan); err != nil {
		t.Fatal(err)
	}
	rows, _ := projectPlanStructure(plan)["resource_changes"].([]map[string]any)
	if len(rows) != 3 {
		t.Fatalf("the projection has %d rows, want 3", len(rows))
	}
	if got := rows[0]["previous_address"]; got != "terraform_data.old[…]" {
		t.Errorf("the moved resource's previous address is %v", got)
	}
	if got := rows[1]["change"]; !reflect.DeepEqual(got, map[string]any{"actions": []string{"no-op"}, "importing": map[string]any{}}) {
		t.Errorf("the imported resource's change is %v", got)
	}
	if _, moved := rows[2]["previous_address"]; moved || len(rows[2]["change"].(map[string]any)) != 1 {
		t.Errorf("the unchanged resource reads %v", rows[2])
	}
}
