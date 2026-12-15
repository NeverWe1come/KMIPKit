package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
import "C"

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"time"
	"unsafe"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// RotationProblemKind is what a RotationProblem is.
type RotationProblemKind string

const (
	// ProblemNameNotMoved: a new key does not have the name: another
	// program rotated the key first, or the server does not move names.
	ProblemNameNotMoved RotationProblemKind = "name not moved"
	// ProblemNotActive: a new key is not Active, and does not wait for an
	// Offset.
	ProblemNotActive RotationProblemKind = "not active"
	// ProblemDates: a date of a new key ends its use, or will before its
	// next rotation.
	ProblemDates RotationProblemKind = "dates"
	// ProblemReplacedNotActive: with an Offset, a replaced key was not left
	// Active: no key protects data until it passes.
	ProblemReplacedNotActive RotationProblemKind = "replaced not active"
	// ProblemNotMarked: a new key does not have the mark of the policies in
	// force.
	ProblemNotMarked RotationProblemKind = "not marked"
	// ProblemUnread: something could not be read, so it is not known to be
	// right.
	ProblemUnread RotationProblemKind = "unread"
	// ProblemOther: a kind of a newer library that this package does not
	// know.
	ProblemOther RotationProblemKind = "other"
)

// UnmarshalText reads what the library says.
func (k *RotationProblemKind) UnmarshalText(text []byte) error {
	switch read := RotationProblemKind(text); read {
	case ProblemNameNotMoved, ProblemNotActive, ProblemDates,
		ProblemReplacedNotActive, ProblemNotMarked, ProblemUnread:
		*k = read
	default:
		*k = ProblemOther
	}
	return nil
}

// RotationProblem is something that is not as it should be after a Rotate,
// although the new key was made.
type RotationProblem struct {
	Kind RotationProblemKind `json:"kind"`
	// Message is the same in words, with the identifier of the key; it may
	// have text of a server: print it with %q.
	Message string `json:"message"`
}

// RotatedKey is one of the two keys of a rotation: its identifiers, as in
// Created, and the states read afterwards: nil if one could not be read,
// and PublicState if it is not a pair.
type RotatedKey struct {
	UniqueIdentifier string         `json:"unique_identifier"`
	PublicKey        string         `json:"public_key"`
	State            *kmipkit.State `json:"state"`
	PublicState      *kmipkit.State `json:"public_state"`
}

// Rotated is what Rotate did.
type Rotated struct {
	// Created is the new key, which has the name now.
	Created RotatedKey `json:"created"`
	// Replaced is the key it replaces, which the server keeps: what
	// decrypts the data encrypted before.
	Replaced RotatedKey `json:"replaced"`
	// Problems are what is not as it should be; empty if nothing is.
	Problems []RotationProblem `json:"problems"`
}

// RotateOptions are the options of Rotate and RotateIfDue.
type RotateOptions struct {
	// Offset is after how long the new key is Active, in whole seconds.
	// nil: at once. Until it passes, Key finds no Active key.
	Offset *time.Duration
}

// MadeUnder is which policies a key was made under, as its mark says.
type MadeUnder string

const (
	// MadeUnderInForce: those in force.
	MadeUnderInForce MadeUnder = "in force"
	// MadeUnderOther: another version, or another set of policies.
	MadeUnderOther MadeUnder = "other"
	// MadeUnderUnmarked: it has no mark.
	MadeUnderUnmarked MadeUnder = "unmarked"
	// MadeUnderUnknown: its mark cannot be read; or an answer of a newer
	// library that this package does not know.
	MadeUnderUnknown MadeUnder = "unknown"
)

// UnmarshalText reads what the library says.
func (m *MadeUnder) UnmarshalText(text []byte) error {
	switch read := MadeUnder(text); read {
	case MadeUnderInForce, MadeUnderOther, MadeUnderUnmarked:
		*m = read
	default:
		*m = MadeUnderUnknown
	}
	return nil
}

// Rules is whether the rules in force would allow a key to be made today.
type Rules string

const (
	// RulesAllowed: it could be made today.
	RulesAllowed Rules = "allowed"
	// RulesRefused: a rule refuses it.
	RulesRefused Rules = "refused"
	// RulesUnknown: something is not known; or an answer of a newer library
	// that this package does not know.
	RulesUnknown Rules = "unknown"
)

// UnmarshalText reads what the library says.
func (r *Rules) UnmarshalText(text []byte) error {
	switch read := Rules(text); read {
	case RulesAllowed, RulesRefused:
		*r = read
	default:
		*r = RulesUnknown
	}
	return nil
}

// RulesToday is what the rules in force say of a key: with RulesRefused, the
// Policy and its Rule; Why it is refused, or what is not known.
type RulesToday struct {
	Rules  Rules  `json:"rules"`
	Policy string `json:"policy"`
	Rule   string `json:"rule"`
	Why    string `json:"why"`
}

// MarkedPolicy is a policy that the mark of a key names: its Version is 16
// digits of its text's SHA-256.
type MarkedPolicy struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Serial  uint64 `json:"serial"`
}

// InventoryKey is a key of an Inventory. Its texts come from the server:
// print them with %q. What the server does not say is nil, or "".
type InventoryKey struct {
	UniqueIdentifier string                          `json:"unique_identifier"`
	ObjectType       kmipkit.ObjectType              `json:"object_type"`
	Names            []string                        `json:"names"`
	State            *kmipkit.State                  `json:"state"`
	Algorithm        *kmipkit.CryptographicAlgorithm `json:"algorithm"`
	Length           *int32                          `json:"length"`
	MadeUnder        MadeUnder                       `json:"made_under"`
	// Policies and Recipe are those its mark names.
	Policies []MarkedPolicy `json:"policies"`
	Recipe   string         `json:"recipe"`
	// Today is whether the rules would allow it today.
	Today RulesToday `json:"today"`
	// Due is whether it is older than its recipe's rotate_every; nil if it
	// is not known.
	Due *bool `json:"due"`
	// Failure is why the key could not be read, or "".
	Failure string `json:"error"`
}

// Inventory is the keys a client sees (Guard.Inventory).
type Inventory struct {
	Keys []InventoryKey `json:"keys"`
	// Complete is false if the server did not give every key it says it has.
	Complete bool `json:"complete"`
}

// InventoryOptions are the options of Inventory.
type InventoryOptions struct {
	// PageSize is how many keys each Locate asks for. 0: 500.
	PageSize int
}

// Key is the Unique Identifier of the Active key named name; of a pair, the
// private key's, and name + PublicSuffix leads to the public one. It asks
// the server each time, so it follows a rotation. As in the methods that
// follow, client sends each request and its hook sees it. An *Error of
// StatusNotFound or StatusSeveral if it is not one key, and of
// StatusNotKnown if the server did not look at the name.
func (g *Guard) Key(ctx context.Context, client *kmipkit.Client, name string) (string, error) {
	key, _, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_KEY, "", name, nil, 0)
	return key, err
}

// Rotate gives the key named name, made as recipe says, new material with
// Re-key (Re-key Key Pair for a pair): a new key that has its name. The old
// one is left as the server leaves it. options may be nil.
//
// Look at Problems: once the server made the new key this does not fail,
// whatever happens to the requests that follow (the connection lost, ctx
// done, the client closed, a hook that refuses). If it was the Re-key that
// failed, and not a refusal, the server may have made the key: ask Key
// before trying again. Before it, the error is the request's, or an *Error: StatusNotFound, StatusSeveral,
// StatusNotAsRecipe, StatusNotKnown or StatusExpired, and StatusRefused if
// no policy in force has the recipe.
func (g *Guard) Rotate(ctx context.Context, client *kmipkit.Client, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotate(ctx, client, C.KMIP_AGILITY_TASK_ROTATE, recipe, name, options)
}

// RotateIfDue is Rotate if the key is older than the rotate_every of its
// recipe; nil, without an error, if it is not due or the recipe has no
// rotate_every. Nothing calls it by itself: call it from one program, or
// one scheduled task.
func (g *Guard) RotateIfDue(ctx context.Context, client *kmipkit.Client, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotate(ctx, client, C.KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe, name, options)
}

func (g *Guard) rotate(ctx context.Context, client *kmipkit.Client, kind C.uint32_t, recipe, name string, options *RotateOptions) (*Rotated, error) {
	var offset *uint32
	if options != nil && options.Offset != nil {
		seconds := *options.Offset / time.Second
		if *options.Offset < 0 || int64(seconds) > math.MaxUint32 {
			return nil, argument("the offset is negative or too long (%v)", *options.Offset)
		}
		whole := uint32(seconds)
		offset = &whole
	}
	_, text, err := g.steps(ctx, client, kind, recipe, name, offset, 0)
	if err != nil || text == "" {
		return nil, err
	}
	return readCheck[*Rotated](text)
}

// Inventory is the keys client sees and, of each, which policies it was
// made under, whether the rules would allow it today and whether it is due
// to rotate. It only reads: a Locate for each page, then a request for each
// key. It fails only if the keys cannot be listed or ctx ends first. options
// may be nil.
func (g *Guard) Inventory(ctx context.Context, client *kmipkit.Client, options *InventoryOptions) (*Inventory, error) {
	size := 0
	if options != nil {
		size = options.PageSize
	}
	if size < 0 || int64(size) > math.MaxInt32 {
		return nil, argument("the page size is negative or too large (%d)", size)
	}
	_, text, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_INVENTORY, "", "", nil, uint32(size))
	if err != nil {
		return nil, err
	}
	return readCheck[*Inventory](text)
}

// steps does a task of kind: the library says each request and what the
// answers mean, and client sends it (decision 0039). It gives the key found,
// or the JSON of the rotation or the inventory. What a request fails with is
// told to the library, which knows whether a new key was made: only then
// does it not end the task.
func (g *Guard) steps(ctx context.Context, client *kmipkit.Client, kind C.uint32_t, recipe, name string, offset *uint32, pageSize uint32) (string, string, error) {
	if client == nil {
		return "", "", argument("the client is nil")
	}
	pointer, err := g.get()
	if err != nil {
		return "", "", err
	}
	var texts cstrings
	defer texts.free()
	task := (*C.kmip_agility_task)(C.calloc(1, C.sizeof_kmip_agility_task))
	defer C.free(unsafe.Pointer(task))
	task.size, task.kind, task.page_size = C.sizeof_kmip_agility_task, kind, C.uint32_t(pageSize)
	task.recipe, task.name = texts.of(recipe), texts.of(name)
	if texts.err != nil {
		return "", "", texts.err
	}
	if offset != nil {
		held := (*C.uint32_t)(C.malloc(C.sizeof_uint32_t))
		defer C.free(unsafe.Pointer(held))
		*held = C.uint32_t(*offset)
		task.offset = held
	}
	var steps *C.kmip_agility_steps
	err = call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_start(pointer, task, C.uint32_t(client.Version()), &steps, e)
	})
	// Until the task ends: the hook may be one that only asks it, and its
	// listener is told every finding.
	defer runtime.KeepAlive(g)
	if err != nil {
		return "", "", err
	}
	defer C.kmip_agility_steps_free(steps)

	var payload []byte
	var failure, stopped error
	for {
		step := C.kmip_agility_step{size: C.sizeof_kmip_agility_step}
		if err := next(steps, payload, failure, &step); err != nil {
			if stopped != nil {
				return "", "", stopped
			}
			var ended *Error
			if failure != nil && errors.As(err, &ended) && ended.Kind == statusSending {
				return "", "", failure
			}
			return "", "", err
		}
		if step.operation == 0 {
			defer C.kmip_agility_step_free(&step)
			return C.GoString(step.unique_identifier), C.GoString(step.json), nil
		}
		payload, failure = send(ctx, client, &step)
		if failure != nil && ctx != nil && ctx.Err() != nil && errors.Is(failure, ctx.Err()) {
			// A rotation goes on to its end, which knows whether there is a
			// new key to tell; the library may take the failure for less.
			stopped = failure
			if kind == C.KMIP_AGILITY_TASK_KEY || kind == C.KMIP_AGILITY_TASK_INVENTORY {
				return "", "", stopped
			}
		}
	}
}

// next tells the library how the last request went, if there was one, and
// writes in step what comes now.
func next(steps *C.kmip_agility_steps, payload []byte, failure error, step *C.kmip_agility_step) error {
	var texts cstrings
	defer texts.free()
	var why *C.char
	var lost bool
	if failure != nil {
		why = texts.text(strings.ReplaceAll(failure.Error(), "\x00", ""))
		var core *kmipkit.Error
		lost = errors.As(failure, &core) && core.ConnectionFailure
	}
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_steps_next(steps, (*C.uint8_t)(unsafe.SliceData(payload)),
			C.size_t(len(payload)), why, C.bool(lost), step, e)
	})
}

// send sends the request of step, which it frees, and gives the payload of
// the answer.
func send(ctx context.Context, client *kmipkit.Client, step *C.kmip_agility_step) ([]byte, error) {
	defer C.kmip_agility_step_free(step)
	request, err := requestOf(step)
	if err != nil {
		return nil, err
	}
	answer, err := client.SendRaw(ctx, request, nil)
	if err != nil {
		return nil, err
	}
	return kmipkit.Encode(answer, kmipkit.EncodingTTLV)
}

// requestOf is the request of step, typed.
func requestOf(step *C.kmip_agility_step) (kmipkit.Request, error) {
	held, err := kmipkit.Decode(kmipkit.EncodingTTLV, C.GoBytes(unsafe.Pointer(step.items), C.int(step.items_len)))
	if err != nil {
		return nil, fmt.Errorf("kmipkit-agility: %w", err)
	}
	items := held.Items
	id := kmipkit.TextID(C.GoString(step.unique_identifier))
	var offset *uint32
	if step.has_offset {
		seconds := uint32(step.offset)
		offset = &seconds
	}
	switch operation := kmipkit.Operation(step.operation); operation {
	case kmipkit.OperationLocate:
		most := int32(step.maximum_items)
		request := &kmipkit.LocateRequest{MaximumItems: &most, Attributes: kmipkit.NewAttributes().Add(items...)}
		if past := int32(step.offset_items); past != 0 {
			request.OffsetItems = &past
		}
		return request, nil
	case kmipkit.OperationGetAttributes:
		return &kmipkit.GetAttributesRequest{UniqueIdentifier: id, AttributeReferences: items}, nil
	case kmipkit.OperationActivate:
		return &kmipkit.ActivateRequest{UniqueIdentifier: id}, nil
	case kmipkit.OperationReKey:
		return &kmipkit.ReKeyRequest{UniqueIdentifier: id, Offset: offset}, nil
	case kmipkit.OperationReKeyKeyPair:
		return &kmipkit.ReKeyKeyPairRequest{PrivateKeyUniqueIdentifier: id, Offset: offset}, nil
	case kmipkit.OperationAddAttribute:
		if len(items) == 1 {
			return &kmipkit.AddAttributeRequest{UniqueIdentifier: id, NewAttribute: items[0]}, nil
		}
	case kmipkit.OperationModifyAttribute:
		if len(items) == 2 {
			return &kmipkit.ModifyAttributeRequest{UniqueIdentifier: id, NewAttribute: items[0], CurrentAttribute: items[1]}, nil
		}
	}
	return nil, &Error{Kind: StatusInternal, Message: fmt.Sprintf(
		"kmipkit-agility: a request this package does not know (%d)", uint32(step.operation))}
}
