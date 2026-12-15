package agility

// What the library does not say today, and a newer one may: tested here,
// on the functions that read it.

import (
	"errors"
	"reflect"
	"testing"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

func TestAVerdictThisPackageDoesNotKnowRefuses(t *testing.T) {
	none := func() []byte { t.Fatal("no message to read"); return nil }
	nothing := func() string { return "" }
	if got := verdictOf(3, nothing, none); got != kmipkit.Refuse("kmipkit-agility: a verdict this package does not know (3)") {
		t.Fatalf("verdict 3: %v", got)
	}
	if got := verdictOf(3, func() string { return "why" }, none); got != kmipkit.Refuse("why") {
		t.Fatalf("verdict 3 with a reason: %v", got)
	}
	if verdictOf(0, nothing, none) != kmipkit.Send() {
		t.Fatal("verdict 0 is not sent")
	}
}

func TestAnAnswerThisPackageDoesNotKnowIsNotLost(t *testing.T) {
	answers, err := readCheck[[]CheckAnswer](`[
		{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "asleep", "since": 3}},
		{"cn": "b", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
			{"name": "main", "vendor": null, "server": null, "product": null, "server_version": null,
			 "kmip": "4.1", "measured": null, "recipes": [{"recipe": "dek", "can": "maybe", "why": "who knows"}]}]}}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := answers[0]; got.Outcome.State != CheckOther || got.Connection != 0 || !got.HasTrouble {
		t.Fatalf("an unknown state: %+v", got)
	}
	report := answers[1].Outcome.Connections[0].Report
	if report.Version != 0x401 || report.Measured != nil ||
		report.Recipes[0] != (RecipeCheck{Recipe: "dek", Can: CapabilityUnknown, Why: "who knows"}) {
		t.Fatalf("an unknown answer: %+v", report)
	}
	var failed *Error
	if _, err := readCheck[[]CheckAnswer]("nothing"); !errors.As(err, &failed) || failed.Kind != StatusInternal {
		t.Fatalf("not JSON: %v", err)
	}
}

func TestOnlyTheFieldsThatFitAreRead(t *testing.T) {
	if !fits(16, 8, 8) || fits(15, 8, 8) {
		t.Fatal("fits")
	}
}

func TestNeitherAKeyNorAPairIsAnError(t *testing.T) {
	if key, err := isKey(1); !key || err != nil {
		t.Fatal("kind 1")
	}
	if key, err := isKey(2); key || err != nil {
		t.Fatal("kind 2")
	}
	var failed *Error
	if _, err := isKey(3); !errors.As(err, &failed) || failed.Kind != StatusInternal {
		t.Fatalf("kind 3: %v", err)
	}
}

func TestTheMessageFilledInIsWipedOnceRead(t *testing.T) {
	item := kmipkit.Text(kmipkit.TagApplicationData, "a secret")
	bytes, err := kmipkit.Encode(item, kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	got := verdictOf(2, func() string { return "" }, func() []byte { return bytes })
	if !reflect.DeepEqual(got, kmipkit.Fill(item)) {
		t.Fatalf("verdict 2: %v", got)
	}
	for _, b := range bytes {
		if b != 0 {
			t.Fatalf("not wiped: %x", bytes)
		}
	}
}

// The same for a rotation and an inventory, and the numbers that are nil.
func TestARotationOfANewerLibraryIsRead(t *testing.T) {
	rotated, err := readCheck[*Rotated](`{"created": {"unique_identifier": "a", "public_key": null, "state": 99,
		"public_state": null}, "replaced": {"unique_identifier": "b", "public_key": "c", "state": null, "public_state": 2},
		"problems": [{"kind": "new", "message": "m"}], "x": 1}`)
	if err != nil {
		t.Fatal(err)
	}
	if *rotated.Created.State != 99 || rotated.Created.PublicState != nil || rotated.Created.PublicKey != "" ||
		rotated.Replaced.State != nil || *rotated.Replaced.PublicState != kmipkit.StateActive ||
		rotated.Problems[0] != (RotationProblem{Kind: ProblemOther, Message: "m"}) {
		t.Fatalf("%+v", rotated)
	}
	inventory, err := readCheck[*Inventory](`{"complete": false, "keys": [{"unique_identifier": "a", "object_type": 77,
		"names": [], "state": null, "algorithm": 2147483649, "length": null, "made_under": "new",
		"policies": [{"name": "n", "version": "v", "serial": 18446744073709551615}],
		"recipe": null, "today": {"rules": "new"}, "due": null, "error": "why"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if key := inventory.Keys[0]; *key.Algorithm != 0x80000001 || key.MadeUnder != MadeUnderUnknown ||
		key.Today.Rules != RulesUnknown || key.Due != nil || key.State != nil || key.Failure != "why" ||
		key.Policies[0].Serial != 1<<64-1 || inventory.Complete {
		t.Fatalf("%+v", inventory)
	}
}
