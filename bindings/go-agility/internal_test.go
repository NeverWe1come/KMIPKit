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
