package protocol

import "fmt"

// ErrUntouched is a backend's proof that a launch failed before its first call
// that could change the daemon, so nothing of the lease can exist or appear
// later (#98). DurableAgent records it like ErrRefused. Unlike a refusal it
// holds even when the request has expired, because no call is outstanding.
var ErrUntouched = fmt.Errorf("%w: no docker change was made", ErrQuarantined)
