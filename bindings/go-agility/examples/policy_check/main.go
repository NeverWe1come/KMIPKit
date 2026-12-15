// Whether a KMS can make the keys of a policy, before the policy is
// published: asked by the program of its own KMS, and by a central server
// of the KMSs each program registered. The KMS is sent a Query and nothing
// else, and no program applies the policy.
//
// The folder is the first argument, and the variables are those of the
// example central.
//
//	go run ./examples/policy_check <the server's folder>
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// next is the policy its author thinks of publishing.
const next = `format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
`

// connection is one to host, with the certificates of the environment.
func connection(host string, port uint16) agility.Connection {
	return agility.Connection{
		Host: host, Port: port, CAFile: common.Required("KMIP_CA"),
		CertificateFile: common.Required("KMIP_CERT"), KeyFile: common.Required("KMIP_KEY"),
	}
}

// Names and reasons come from the programs and their KMSs, and may hold
// anything: %q escapes what would reach the terminal.
func show(indent string, report *agility.KMSReport) {
	for _, recipe := range report.Recipes {
		fmt.Printf("%s%q: %s, %q\n", indent, recipe.Recipe, recipe.Can, recipe.Why)
	}
}

func alone(ctx context.Context, options *kmipkit.Options) error {
	// [alone]
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer client.Close()
	policy, err := agility.PolicyFromYAML(next)
	if err != nil {
		return err
	}
	defer policy.Close()
	report, err := policy.Check(ctx, client)
	if err != nil {
		return err
	}
	show("", report)
	// [/alone]
	return nil
}

func run(folder string) error {
	core := common.Options(nil)
	if err := alone(context.Background(), core); err != nil {
		return err
	}

	kms := connection(core.Host, core.Port)
	central, err := agility.StartCentral(&agility.CentralOptions{
		Folder: folder, Address: "127.0.0.1:0", CAFile: common.Required("KMIP_CA"),
		CertificateFile: common.Required("CENTRAL_CERT"), KeyFile: common.Required("CENTRAL_KEY"),
	})
	if err != nil {
		return err
	}
	defer central.Close()
	source, err := agility.SourceCentral(connection("localhost", central.Port()))
	if err != nil {
		return err
	}
	store, err := agility.NewStore(source, nil)
	if err != nil {
		return err
	}
	defer store.Close()
	// [ask]
	// The program says which of its KMSs may be checked: here two names for
	// one KMS.
	for _, name := range []string{"main", "backup"} {
		if err := store.CheckWith(name, kms); err != nil {
			return err
		}
	}
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	// The server asks every program, for 30 seconds at most. Just started,
	// the program may not listen yet: asked again, for 10 seconds.
	for range 100 {
		answers, err := central.Check(next, "*", 30*time.Second)
		if err != nil {
			return err
		}
		if len(answers) == 0 || answers[0].Outcome.State == agility.CheckNotConnected {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		for _, answer := range answers {
			fmt.Printf("%q: %s\n", answer.CN, answer.Outcome.State)
			for _, checked := range answer.Outcome.Connections {
				if checked.Report == nil {
					fmt.Printf("  %q: not checked: %q\n", checked.Name, checked.Failure)
					continue
				}
				fmt.Printf("  %q: KMIP %s\n", checked.Name, checked.Report.Version)
				show("    ", checked.Report)
			}
		}
		return nil
	}
	// [/ask]
	return errors.New("the program does not listen to the server")
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: policy_check <the server's folder>")
		os.Exit(2)
	}
	common.Exit(run(os.Args[1]))
}
