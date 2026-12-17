// Which policies each program is given: the central server's clients.yaml,
// by the Common Name of each program's certificate. A policy given to the
// program reaches it (Put), and one no longer given is taken away (Notify,
// then the program reads its set again).
//
// The variables are those of examples/central; the folder of the server is
// one of the example's own.
//
//	go run ./examples/policy_targeting
package main

import (
	"fmt"

	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// orders is a second policy, besides the sample.
const orders = `format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
`

// [assign]
// assign writes the assignments: the programs whose Common Name starts with
// pay- are given pay; every other program, others. The first line that
// matches decides.
func assign(folder, pay, others string) error {
	return common.Write(folder, "clients.yaml", fmt.Sprintf(`format: 1
clients:
  - cn: pay-*
    policies: [%s]
  - cn: "*"
    policies: [%s]
`, pay, others))
}

// [/assign]

func given(guard *agility.Guard) error {
	policies, err := guard.Policies()
	if err != nil {
		return err
	}
	names := []string{}
	for _, policy := range policies {
		names = append(names, policy.Name())
		policy.Close()
	}
	fmt.Printf("given: %q\n", names)
	return nil
}

// told waits for the change, and says it.
func told(changes <-chan agility.Change, kind agility.ChangeKind) error {
	change, err := common.Expect(changes, kind)
	if err != nil {
		return err
	}
	fmt.Printf("the store: %q %s: %s\n", change.Policy, common.ChangeName(change.Kind), change.Message)
	return nil
}

func run(folder string) error {
	if err := common.Write(folder, "orders.yaml", orders); err != nil {
		return err
	}
	if err := assign(folder, "payments, orders", "payments"); err != nil {
		return err
	}
	// [targeting]
	// The program: its certificate is that of KMIP_CERT, whose Common Name
	// does not start with pay-: it is given payments only.
	central, err := common.Central(folder)
	if err != nil {
		return err
	}
	defer central.Close()
	store, err := common.CentralStore(central)
	if err != nil {
		return err
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	changes := make(chan agility.Change, 16)
	if err := store.OnChange(func(change agility.Change) { changes <- change }); err != nil {
		return err
	}
	if err := given(guard); err != nil {
		return err
	}
	if err := common.WaitListening(central); err != nil {
		return err
	}

	// Every program is given orders too: the server sends it.
	if err := assign(folder, "payments, orders", "payments, orders"); err != nil {
		return err
	}
	if err := told(changes, agility.ChangeApplied); err != nil {
		return err
	}
	if err := given(guard); err != nil {
		return err
	}

	// And then no longer: the server tells the program, which reads its set
	// again, and stops applying it.
	if err := assign(folder, "payments, orders", "payments"); err != nil {
		return err
	}
	if err := told(changes, agility.ChangeWithdrawn); err != nil {
		return err
	}
	return given(guard)
	// [/targeting]
}

func main() {
	common.Exit(common.InFolder("targeting", run))
}
