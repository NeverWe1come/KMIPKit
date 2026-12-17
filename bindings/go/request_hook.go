//go:build cgo

// Built only with cgo, as every file that names the library's types: an
// Item is one. Without cgo, nocgo.go says why the package does not build.

package kmipkit

// RequestHook is a function asked about every request message before it
// leaves (Options.RequestHook, Client.SetRequestHook,
// AsyncPool.SetRequestHook): to send it, refuse
// it, or send it with fields added (docs/request-hook.md).
//
// It is given the request message without the credentials of its header,
// decoded for it: the item is its own, and changing it changes nothing
// unless it is returned in Fill. It is called on the goroutine that makes
// the call (every goroutine using a Pool, perhaps several at once) and on
// the thread of an AsyncPool, so it must be quick, must not block, and cannot
// use the client it was given to (an error of kind StatusInvalidArgument), nor
// must it use the pool. A panic refuses the request, with
// the value of the panic as its reason.
type RequestHook func(message *Item) Verdict

// Verdict is what a RequestHook says of a request message, made by Send,
// Refuse or Fill. The zero Verdict, which a hook returns when it says
// nothing, refuses the request, as Fill(nil) does: a request the rule could
// not judge is not sent.
type Verdict struct {
	said    said
	reason  string
	message *Item
	wipe    bool
}

// said is what a Verdict says; the zero value is nothing.
type said uint8

const (
	saidNothing said = iota
	saidSend
	saidRefuse
	saidFill
)

// Send is the Verdict that sends the message as it is.
func Send() Verdict { return Verdict{said: saidSend} }

// Refuse is the Verdict that does not send the message: the call fails
// with an error of StatusRefused whose message carries reason.
func Refuse(reason string) Verdict { return Verdict{said: saidRefuse, reason: reason} }

// Fill is the Verdict that sends message instead: the same message with
// fields added. Only its batch items are taken, and they may only add to
// what the program wrote; anything else makes the call fail with
// StatusRefused, and so does a nil message.
func Fill(message *Item) Verdict { return Verdict{said: saidFill, message: message} }

// FillAndWipe is Fill, and Item.Wipe of message once it is written or has
// failed: for a message made for this request, which may carry a key. An
// item in it that the program uses elsewhere is wiped too.
func FillAndWipe(message *Item) Verdict {
	return Verdict{said: saidFill, message: message, wipe: true}
}
