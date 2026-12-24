package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/distribution/reference"
	"github.com/docker/distribution"
	dcontext "github.com/docker/distribution/context"
	"github.com/docker/distribution/registry/api/errcode"
	v2 "github.com/docker/distribution/registry/api/v2"
)

type failingUploadWriter struct {
	distribution.BlobWriter
}

func (failingUploadWriter) ID() string                   { return "upload-id" }
func (failingUploadWriter) Cancel(context.Context) error { return errUploadStorage }
func (failingUploadWriter) Close() error                 { return errUploadStorage }

var errUploadStorage = errors.New("storage driver failure")

type uploadTestRepository struct {
	distribution.Repository
	name reference.Named
}

func (r uploadTestRepository) Named() reference.Named { return r.name }

func TestBlobUploadActionableErrors(t *testing.T) {
	name, err := reference.WithName("library/example")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		method      string
		path        string
		contentType string
		handle      func(*blobUploadHandler, http.ResponseWriter, *http.Request)
		status      int
		code        errcode.ErrorCode
		wantMessage string
	}{
		{"cancel failure", http.MethodDelete, "/", "", (*blobUploadHandler).CancelBlobUpload, http.StatusInternalServerError, errcode.ErrorCodeUnknown, "cancel the blob upload"},
		{"close failure", http.MethodGet, "/", "", (*blobUploadHandler).GetUploadStatus, http.StatusInternalServerError, errcode.ErrorCodeUnknown, "read the status of the blob upload"},
		{"unsupported content type", http.MethodPatch, "/", "text/plain", (*blobUploadHandler).PatchBlobData, http.StatusUnsupportedMediaType, v2.ErrorCodeUnsupportedMediaType, "Use application/octet-stream"},
		{"missing digest", http.MethodPut, "/", "", (*blobUploadHandler).PutBlobUploadComplete, http.StatusBadRequest, v2.ErrorCodeDigestInvalid, "digest query parameter is missing"},
		{"malformed digest", http.MethodPut, "/?digest=no-separator", "", (*blobUploadHandler).PutBlobUploadComplete, http.StatusBadRequest, v2.ErrorCodeDigestInvalid, "algorithm:encoded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Header.Set("Content-Type", tc.contentType)
			ctx := dcontext.WithRequest(r.Context(), r)
			w := httptest.NewRecorder()
			handler := &blobUploadHandler{
				Context: &Context{Context: ctx, Repository: uploadTestRepository{name: name}},
				Upload:  failingUploadWriter{},
			}

			tc.handle(handler, w, r)
			if err := errcode.ServeJSON(w, handler.Errors); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d. Body: %s", w.Code, tc.status, w.Body.String())
			}
			var body struct {
				Errors []errcode.Error `json:"errors"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Errors) != 1 {
				t.Fatalf("expected one error, got %v", body)
			}
			got := body.Errors[0]
			if got.Code != tc.code || !strings.Contains(got.Message, tc.wantMessage) {
				t.Fatalf("unexpected API error: %#v", got)
			}
			if tc.status == http.StatusInternalServerError {
				detail, ok := got.Detail.(map[string]any)
				requestID := dcontext.GetRequestID(ctx)
				if !ok || requestID == "" || detail["request_id"] != requestID || strings.Contains(w.Body.String(), errUploadStorage.Error()) {
					t.Fatalf("expected safe request correlation, got %s", w.Body.String())
				}
			}
		})
	}
}
