package s3

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/service/s3"
)

func TestForcePathStyle(t *testing.T) {
	const endpoint = "https://objects.example.com"
	for _, tc := range []struct {
		name     string
		endpoint string
		value    interface{}
		wantPath string
	}{
		{"custom default", endpoint, nil, "/test-bucket/key"},
		{"custom path", endpoint, true, "/test-bucket/key"},
		{"custom virtual", endpoint, false, "/key"},
		{"string false", endpoint, "false", "/key"},
		{"regional default", "", nil, "/key"},
		{"regional path", "", "true", "/test-bucket/key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]interface{}{
				"region": "us-west-2", "regionendpoint": tc.endpoint, "bucket": "test-bucket",
				"accesskey": "example", "secretkey": "example",
			}
			if tc.value != nil {
				params["forcepathstyle"] = tc.value
			}
			d, err := FromParameters(params)
			if err != nil {
				t.Fatal(err)
			}
			client := d.StorageDriver.(*driver).S3
			req, _ := client.GetObjectRequest(&s3.GetObjectInput{Bucket: aws.String("test-bucket"), Key: aws.String("key")})
			if err := req.Build(); err != nil {
				t.Fatal(err)
			}
			if got := req.HTTPRequest.URL.Path; got != tc.wantPath {
				t.Errorf("path = %q, want %q", got, tc.wantPath)
			}
		})
	}
	for _, value := range []interface{}{"invalid", 1} {
		_, err := FromParameters(map[string]interface{}{
			"region": "us-west-2", "bucket": "test-bucket", "forcepathstyle": value,
		})
		if err == nil || !strings.Contains(err.Error(), "forcepathstyle") {
			t.Errorf("forcepathstyle=%v: expected a parameter error, got %v", value, err)
		}
	}
}

type endpointTransport func(*http.Request) (*http.Response, error)

func (f endpointTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVirtualHostedRequests(t *testing.T) {
	d, err := FromParameters(map[string]interface{}{
		"region": "us-west-2", "regionendpoint": "https://objects.example.com",
		"bucket": "test-bucket", "rootdirectory": "/prefix", "forcepathstyle": false,
		"accesskey": "example", "secretkey": "example",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Exercise the real SDK request builder and signer without contacting S3.
	const key = "prefix/blobs/data"
	steps := []struct{ method, path, prefix, uploadID, body string }{
		{"PUT", "/" + key, "", "", ""},
		{"GET", "/" + key, "", "", "content"},
		{"GET", "/", "prefix/blobs/", "",
			"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>" + key + "</Key></Contents></ListBucketResult>"},
		{"GET", "/", key, "",
			"<ListMultipartUploadsResult><Upload><Key>" + key + "</Key><UploadId>id</UploadId></Upload></ListMultipartUploadsResult>"},
		{"GET", "/" + key, "", "id",
			"<ListPartsResult><IsTruncated>false</IsTruncated><Part><PartNumber>1</PartNumber><ETag>first</ETag><Size>5242880</Size></Part></ListPartsResult>"},
		{"PUT", "/" + key, "", "id", ""},
		{"POST", "/" + key, "", "id", "<CompleteMultipartUploadResult/>"},
	}
	client := d.StorageDriver.(*driver).S3
	client.Config.HTTPClient = &http.Client{Transport: endpointTransport(func(r *http.Request) (*http.Response, error) {
		if len(steps) == 0 {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		}
		want := steps[0]
		steps = steps[1:]
		q := r.URL.Query()
		if r.URL.Host != "test-bucket.objects.example.com" || r.Method != want.method ||
			r.URL.Path != want.path || q.Get("prefix") != want.prefix ||
			q.Has("uploads") != (want.prefix == key) || q.Get("uploadId") != want.uploadID ||
			(want.method == "PUT" && want.uploadID != "" && q.Get("partNumber") != "2") {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Etag": {"second"}}, Body: io.NopCloser(strings.NewReader(want.body))}, nil
	})}

	ctx := context.Background()
	if err := d.PutContent(ctx, "/blobs/data", []byte("content")); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetContent(ctx, "/blobs/data"); err != nil || string(got) != "content" {
		t.Fatalf("GetContent returned %q, %v", got, err)
	}
	if paths, err := d.List(ctx, "/blobs"); err != nil || len(paths) != 1 || paths[0] != "/blobs/data" {
		t.Fatalf("List returned %v, %v", paths, err)
	}
	w, err := d.Writer(ctx, "/blobs/data", true)
	if err != nil {
		t.Fatal(err)
	}
	if w.Size() != 5242880 {
		t.Fatalf("resumed size %d, want 5242880", w.Size())
	}
	if _, err := w.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if len(steps) != 0 {
		t.Fatalf("missing %d requests", len(steps))
	}
}
