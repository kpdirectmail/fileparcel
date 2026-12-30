package httpx

import (
	"bytes"
	"encoding/json"
	"fmt"

	"fileparcel/internal/core"
)

// maxDeclared mirrors uploads.MaxFilesPerCall (web packages do not import
// services).
const maxDeclared = 5000

// checkDeclared refuses an upload declaration with too many entries before
// Decode builds them: "{}," is 3 bytes and becomes a struct of 88, so a body
// of 8 MiB, which every visitor with an upload link may send, took more than
// 1 GB of memory until the uploads service refused it. v is what Decode
// decodes data into; whatever else is wrong with data is left to it. It has to
// read data as Decode does, only up to the end of the first value:
// json.Unmarshal would refuse what follows it instead of counting.
func checkDeclared(v any, data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var err error
	switch v.(type) {
	case *core.BatchInput:
		err = dec.Decode(&struct {
			Files entryCount `json:"files"`
		}{})
	case *[]core.UploadFileInput:
		err = dec.Decode(new(entryCount))
	}
	if e := core.AsError(err); e != nil {
		return e
	}
	return nil
}

// entryCount counts the elements of a JSON array without keeping them, up to
// maxDeclared.
type entryCount int

func (n *entryCount) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil
	}
	for *n = 0; dec.More(); *n++ {
		if *n == maxDeclared {
			return core.Invalid("files", fmt.Sprintf("at most %d entries per request", maxDeclared))
		}
		if err := dec.Decode(new(skipped)); err != nil {
			return err
		}
	}
	return nil
}

// skipped is a JSON value nobody looks at.
type skipped struct{}

func (*skipped) UnmarshalJSON([]byte) error { return nil }
