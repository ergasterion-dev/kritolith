# Race in resty v2.10.0 request body buffers leaks one request's body into another

resty v2.10.0 (commit 105f7185be505f070bfb19df4c3a4535058e0f84) returns the same `*bytes.Buffer` to its `sync.Pool`
twice.

`handleRequestBody` in `middleware.go` calls `releaseBuffer(r.bodyBuf)` (in
`util.go`) at the start of every attempt, but the request body wrapper also returns
the buffer when the body is closed. After a retry the buffer is in the pool twice,
so two concurrent or consecutive requests can share it: bodies get written twice
(`{...}{...}`) or one request is sent with another request's body.

Impact: request bodies (credentials, tokens, personal data) can be sent to the wrong
endpoint; seen in practice in terraform-provider-linode.

## Reproduce

Drop this test into the repository root at commit `105f7185be505f070bfb19df4c3a4535058e0f84` and run `go test -race -run TestPoC -count=1 .` from that directory. On the affected code the race detector reports a data race on the shared body buffer and the test fails; it passes once the issue is fixed.

```go
package resty

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Reproducer based on issue #743 (linked from GHSA-xwh9-gc39-5298), with
// testify replaced by plain checks. Vulnerable: handleRequestBody returns the
// pooled body buffer to the sync.Pool again after the request body has already
// returned it, so after a retry two requests can share one buffer and a body
// gets written twice or leaks into another request. Fixed: every request sees
// exactly its own body. Several goroutines retry on one client so that two
// requests hold the shared buffer at once, which `go test -race` reports.
func TestPoCRequestBodyWrittenOnce(t *testing.T) {
	type payload struct {
		Status int `json:"status"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var p *payload
		if err := json.Unmarshal(b, &p); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "error deserializing request body: %s, body=%s", err, b)
			return
		}
		w.WriteHeader(p.Status)
	}))
	defer srv.Close()

	client := New().
		AddRetryCondition(func(r *Response, err error) bool {
			return err != nil || r.StatusCode() > 499
		}).
		SetRetryCount(1)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				for _, want := range []int{http.StatusInternalServerError, http.StatusOK} {
					resp, err := client.R().SetBody(payload{want}).Execute(http.MethodPost, srv.URL)
					if err != nil {
						t.Errorf("iteration %d: %v", i, err)
						return
					}
					if resp.StatusCode() != want || len(resp.Body()) != 0 {
						t.Errorf("iteration %d: status %d body %q, want status %d and empty body", i, resp.StatusCode(), resp.Body(), want)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}
```
